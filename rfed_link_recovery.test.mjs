// REGRESSION GUARD — do not delete, do not weaken.
//
// A failed RFed link must not be terminal for the session.
//
// Establishment over this transport fails sometimes — it is lossy enough that
// rfed's own §1 assert fires on link.establish taking 7-37s, and one dropped
// LINKREQUEST or LRPROOF ends the attempt. Until 2026-08-17 that was permanent:
// _ensureRfedLink rejected, the cached link was dropped, and nothing ever drove
// the operation again, so a single lost packet silently cost distro
// registration and pull until the page was reloaded. Verified against the live
// node that day: rfed received, accepted and proved these link requests
// normally, and concurrent links to several of its destinations established
// fine — so the loss is ordinary transient packet loss, not a bug to be
// designed around.
//
// The recovery is ported from the reference LXMF propagation router and is
// deliberately NOT a retry loop (DESIGN_PRINCIPLES §3 forbids one, and
// LXMRouter has none):
//
//   - a state per link, like LXMRouter.PR_*, so failure is inspectable
//   - a janitor clearing CLOSED links, like LXMRouter.jobs()
//   - re-entry driven by an EVENT — the reference re-calls
//     request_messages_from_propagation_node() when a path appears
//     (__request_messages_path_job); we re-drive when the service announces
//     (every 6 hours since RFed-rust b5ba134, 2026-09-23; 15 minutes before),
//     and the persistent links also when the exchange or the page comes back
//
// Since RFed version 3 (RFed-spec-next RFed.md §3.1) the device's one link at
// its node counts as up only once the node accepts its hello: on each new
// link the device identifies with Reticulum's identify, says /hello [true,
// nil], and sends nothing else until the node answers [true, ...]; a refused,
// unreadable or unanswered hello closes the link (our close, which re-opens
// nothing), and that attempt has failed.
//
// These tests run the real shipped methods against stubs.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const appSource = await readFile(new URL("./app.js", import.meta.url), "utf8");

function extractMethod(signature) {
    const start = appSource.indexOf(`\n    ${signature} {`);
    assert.notEqual(start, -1, `${signature} is missing from app.js`);
    const bodyStart = appSource.indexOf("{", start);
    let depth = 0;
    for (let i = bodyStart; i < appSource.length; i++) {
        if (appSource[i] === "{") depth++;
        else if (appSource[i] === "}") {
            depth--;
            if (depth === 0) return appSource.slice(bodyStart + 1, i);
        }
    }
    throw new Error(`could not brace-match ${signature}`);
}

/** A stub carrying the real _rfedDeferUntilAnnounce / _rfedRunPending bodies. */
function makeClient({ now = 1_000_000 } = {}) {
    const deferBody = extractMethod("_rfedDeferUntilAnnounce(key, label, run)");
    const runBody = extractMethod("_rfedRunPending(key)");
    const warnings = [];
    const self = {
        _rfedPending: new Map(),
        _rfedLinkState: new Map(),
        _now: now,
    };
    const console_ = {
        warn: (...a) => warnings.push(a.join(" ")),
        log: () => {},
    };
    const TIMEOUT = 45 * 60 * 1000;
    self._rfedDeferUntilAnnounce = new Function(
        "key", "label", "run", "self", "console", "Date", "RFED_PENDING_TIMEOUT_MS",
        deferBody.replaceAll("this.", "self."),
    ).bind(null);
    self._rfedRunPending = new Function(
        "key", "self", "console", "Date", "RFED_PERSISTENT_KEYS", "RFED_PENDING_TIMEOUT_MS",
        runBody.replaceAll("this.", "self."),
    ).bind(null);
    return {
        self, warnings,
        defer: (k, l, r) => self._rfedDeferUntilAnnounce(k, l, r, self, console_, { now: () => self._now }, TIMEOUT),
        run: (k) => self._rfedRunPending(k, self, console_, { now: () => self._now }, ["link"], TIMEOUT),
    };
}

test("a failed operation is parked, not lost", () => {
    const c = makeClient();
    let ran = 0;
    c.defer("distro.register", "distro registration", () => { ran++; });
    assert.equal(c.self._rfedPending.size, 1, "the intent must be recorded");
    assert.equal(ran, 0, "parking must not run it immediately");
});

test("the service announce re-drives the parked operation exactly once", async () => {
    const c = makeClient();
    let ran = 0;
    c.defer("distro.register", "distro registration", () => { ran++; });
    c.run("distro.register");
    // run() is dispatched through Promise.resolve() on purpose: a throwing
    // operation must not break the announce handler that re-drove it.
    await Promise.resolve();
    assert.equal(ran, 1, "the announce must re-drive it");
    c.run("distro.register");
    await Promise.resolve();
    assert.equal(ran, 1, "a second announce must not run it again — the intent is consumed");
});

test("only one intent is held per aspect", async () => {
    const c = makeClient();
    let first = 0, second = 0;
    c.defer("distro.register", "registration", () => { first++; });
    c.defer("distro.register", "pull", () => { second++; });
    assert.equal(c.self._rfedPending.size, 1);
    c.run("distro.register");
    await Promise.resolve();
    assert.equal(first, 1, "the first intent wins");
    assert.equal(second, 0, "re-driving the same intent twice is duplicate work, not resilience");
});

test("an expired intent is dropped rather than fired late", () => {
    const c = makeClient();
    let ran = 0;
    c.defer("distro.register", "distro registration", () => { ran++; });
    c.self._now += 46 * 60 * 1000; // past RFED_PENDING_TIMEOUT_MS
    c.run("distro.register");
    assert.equal(ran, 0, "past the timeout the reference gives up (PR_NO_PATH)");
    assert.equal(c.self._rfedPending.size, 0, "and the intent is cleared");
});

test("an announce for an unrelated service does nothing", () => {
    const c = makeClient();
    let ran = 0;
    c.defer("distro.register", "distro registration", () => { ran++; });
    c.run("channel");
    assert.equal(ran, 0);
    assert.equal(c.self._rfedPending.size, 1, "the distro intent must still be waiting");
});

// ── Structural guarantees ────────────────────────────────────────────────

test("link close records a state instead of silently dropping the link", () => {
    const ensure = extractMethod("_ensureRfedLink()");
    assert.match(ensure, /_rfedLinkState\.set\(key, RFED_LINK_ESTABLISHING\)/,
        "establishment must be an observable state");
    assert.match(ensure, /_rfedLinkState\.set\(key, RFED_LINK_ESTABLISHED\)/,
        "success must be an observable state");
    assert.match(ensure, /_rfedLinkState\.set\(key, ready \? RFED_LINK_IDLE : RFED_LINK_FAILED\)/,
        "close must record whether the link was ever up, its hello accepted (RFed.md §3.1) — the janitor step " +
        "from LXMRouter.jobs()");
});

test("re-driving is event-driven, never scheduled", () => {
    const defer = extractMethod("_rfedDeferUntilAnnounce(key, label, run)");
    const run = extractMethod("_rfedRunPending(key)");
    for (const [name, body] of [["_rfedDeferUntilAnnounce", defer], ["_rfedRunPending", run]]) {
        assert.doesNotMatch(body, /setTimeout|setInterval/,
            `${name} must not schedule anything — DESIGN_PRINCIPLES §3 forbids ` +
            `retry loops, and the reference re-drives on the path-available ` +
            `event, not on a timer`);
    }
});

test("the announce handler re-drives pending work", () => {
    const handler = extractMethod("_markRfedServiceReady(aspects, event)");
    assert.match(handler, /_rfedRunPending\(key\)/,
        "the service announce is our path-available event and must re-drive");
});

test("distro registration and pull both park on a failed link", () => {
    for (const sig of ["async _registerDistro()", "async _pullDistroMessages()"]) {
        const body = extractMethod(sig);
        assert.match(body, /_rfedDeferUntilAnnounce\(/,
            `${sig} must park its intent when the link failed, or one lost ` +
            `packet costs the feature for the whole session`);
        assert.match(body, /RFED_LINK_FAILED/,
            `${sig} must only park on an establishment failure, not on every error`);
    }
});

// ── Persistent rfed.link: re-open once when it closes under us ────────────
//
// The keepalive defect of 2026-09-29 had an app half: after an established
// rfed.link closed, nothing re-opened it and nothing pulled again, so every
// post rfed deferred for this subscriber waited for a page reload. The fix
// ports the app-links persistent model (app-links/src/lib.rs 414-497): a
// one-shot "reopen armed" flag, consumed when a link that was up closes
// under us and armed again by the next link's coming up and by explicit
// events; a re-open that fails is parked for the service's announce.
//
// In RFed version 3 a link is up once the node accepts its hello: every new
// rfed.link identifies, says /hello [true, nil] and sends nothing else until
// the answer, and only [true, ...] puts it in _rfedLinks. The answer lists
// what the node holds for the device and what waits there, and goes to the
// run after the hello (_takeHello, _runAfterHello), which sends only the
// differences and pulls what is listed. Nothing is re-bound on a new link,
// and it pulls nothing itself. The link is held while a node is configured
// (_rfedPersistentBound): the node pushes on it what arrives for the device.
//
// These run the real shipped method bodies over real Links: each link
// _ensureRfedLink makes is the client's end of a real Link pair
// (test_link_pair.mjs), with only the handshake skipped, and the pair's
// other end is a stand-in node, which takes the identify and answers each
// request. Any app-level setTimeout/setInterval on these paths fails them.

import Link from "./lib/rns/link.js";
import Packet from "./lib/rns/packet.js";
import Cryptography from "./lib/rns/cryptography.js";
import { DistroUploads } from "./lib/distro_upload.js";
import MsgPack from "./lib/rns/msgpack.js";
import Identity from "./lib/rns/identity.js";
import LXMRouter from "./lib/rns/lxmf/lxmf_router.js";
import * as Rfed from "./lib/rfed.js";
import { Buffer } from "node:buffer";
import { linkPair } from "./test_link_pair.mjs";
import { fn as appFunction, withoutBackup } from "./test_app_source.mjs";

/** `const NAME = <expr>;` from app.js, evaluated over `env`. */
function extractConst(name, env = {}) {
    const match = new RegExp(`\\nconst ${name} = ([\\s\\S]*?);\\n`).exec(appSource);
    assert.ok(match, `${name} is missing from app.js`);
    const names = Object.keys(env);
    return new Function(...names, `return (${match[1]});`)(...names.map((n) => env[n]));
}

const LXMF_PROPAGATION_FORM_OVERHEAD = extractConst("LXMF_PROPAGATION_FORM_OVERHEAD");
const RFED_PUSH_REQUEST_ENVELOPE = extractConst("RFED_PUSH_REQUEST_ENVELOPE");
const APP_CONSTS = {
    RFED_PERSISTENT_KEYS: extractConst("RFED_PERSISTENT_KEYS"),
    RFED_LINK_IDLE: extractConst("RFED_LINK_IDLE"),
    RFED_LINK_ESTABLISHING: extractConst("RFED_LINK_ESTABLISHING"),
    RFED_LINK_ESTABLISHED: extractConst("RFED_LINK_ESTABLISHED"),
    RFED_LINK_FAILED: extractConst("RFED_LINK_FAILED"),
    RFED_PENDING_TIMEOUT_MS: extractConst("RFED_PENDING_TIMEOUT_MS"),
    RFED_LINK_MAX_REQUEST_SIZE: extractConst("RFED_LINK_MAX_REQUEST_SIZE",
        { LXMRouter, LXMF_PROPAGATION_FORM_OVERHEAD, RFED_PUSH_REQUEST_ENVELOPE }),
    RFED_HELLO_RENEW_MS: extractConst("RFED_HELLO_RENEW_MS"),
    RFED_HELLO_PULL_PAGES: extractConst("RFED_HELLO_PULL_PAGES"),
};
const rfedRequestTimeoutMs = appFunction("rfedRequestTimeoutMs", "link", {
    TRAFFIC_TIMEOUT_FACTOR: extractConst("TRAFFIC_TIMEOUT_FACTOR"), RESPONSE_MAX_GRACE_MS: extractConst("RESPONSE_MAX_GRACE_MS"),
});

/** A real method body, `this.` read as `self.`, its free names from env. */
function compileMethod(signature, env) {
    const body = extractMethod(signature).replaceAll("this.", "self.");
    const params = signature.slice(signature.indexOf("(") + 1, signature.lastIndexOf(")"))
        .split(",").map((p) => p.trim()).filter(Boolean);
    const names = Object.keys(env);
    const fn = new Function(...names, "self", ...params,
        signature.startsWith("async ") ? `return (async () => {${body}})();` : body);
    return (self) => (...args) => fn(...names.map((n) => env[n]), self, ...args);
}

const methodName = (signature) => signature.replace(/^async /, "").split("(")[0];

const PERSISTENT_METHODS = [
    "_ensureRfedLink()", "async _sayHello(link)", "async _rfedHelloAgain(link, trigger)",
    "_rfedPersistentBound(key)", "_onRfedLinkEstablished(key, link, hello)", "_takeHello(link, hello, comingUp)",
    "_onRfedLinkClosed(key, link)", "_redriveRfedLink(key, trigger)",
    "_rfedRefusalClosesLink(read, what)", "_closeRefusedRfedLink(key, what)",
    "_rfedDeferUntilAnnounce(key, label, run)", "_rfedRunPending(key)", "_onPageResume(trigger)",
    "async _rfedRequest(path, packedValue)", "async _rfedLinkFor(path)", "_rfedLinkAvailable()",
    "_waitForRfedService(aspects)", "async _rfedAsk(path, packedValue)", "_rfedCarrier()",
    "async pullChannel(channelName)", "async openChannel(channelName)", "_exchangeIsDown()",
    "_homeRequestUnanswered(link, path)", "_homeRequestAnswered(link)",
];

/** The run after a hello and what it reckons with (withRealRun). */
const HELLO_RUN_METHODS = [
    "async _runAfterHello(link, hello, comingUp)", "_rfedOwn()", "async _distroAtHello(hello, after)",
    "async _pullListedChannel(ch)",
];

/**
 * Let the link events and the promise chains after them run. Each listener
 * is a setTimeout 0 (utils/events.js), which Node runs no earlier than 1 ms
 * later, and each packet on the wire a setImmediate (test_link_pair.mjs),
 * so every round waits for both.
 */
const settle = async (rounds = 4) => {
    for (let i = 0; i < rounds; i++) {
        await new Promise((r) => setTimeout(r, 0));
        await new Promise((r) => setImmediate(r));
    }
};

/** Wait, a round at a time, for `probe`: what it waits for is an event; the bound is a failure only. */
async function until(probe, what) {
    for (let i = 0; i < 200; i++) {
        if (probe()) return;
        await settle(1);
    }
    assert.fail(`never happened: ${what}`);
}

/** The path a request carries, from its path hash (RNS/Link.py request() sends truncated_hash(path)). */
const PATH_BY_HASH = new Map(Object.values(Rfed.PATH)
    .map((p) => [Cryptography.truncatedHash(Buffer.from(p, "utf8")).toString("hex"), p]));
const pathOf = (hash) => PATH_BY_HASH.get(Buffer.from(hash).toString("hex")) ?? `?${Buffer.from(hash).toString("hex").slice(0, 12)}`;

/** The node's answer to an accepted hello (RFed.md §3.2), by position:
 *  [true, channels, distros, relays, waiting, lxmf held, vip cost]. */
const accepted = ({ channels = [], distros = [], relays = [], waiting = [], lxmfHeld = 0, vipCost = null } = {}) =>
    [true, channels, distros, relays, waiting, lxmfHeld, vipCost];

/**
 * A stub RnsClient carrying the real persistent-link bodies, and the node at
 * the other end of each link it makes. `channels` are subscribed channels;
 * `opened` the ones opened this session; `screen.name` the one on screen
 * (the first opened, unless a test moves it).
 *
 * Each link _ensureRfedLink makes is the client's end of a real Link pair;
 * its establish() only records the attempt (`attempt`), and a test
 * completes the handshake (establish()). The pair's other end is the node:
 * it records what it takes on each link in order (`node.seen`: the identify,
 * then each request with its decoded data and the caller its link's
 * identify made known), and answers the hello with `node.hello(entry)`
 * (accepted, nothing listed) and any other request with `node.answer(entry)`
 * (a pull an empty page, anything else [true]); an answer that is a promise
 * is sent when it settles, undefined never. The run after an accepted hello
 * is recorded ("hello run on <link>[, coming up]"); withRealRun puts the
 * shipped one in its place. app methods read `Date.now()` from `clock`.
 */
function makePersistent({ channels = ["general"], opened = channels, distro = false, held = true } = {}) {
    const screen = { name: opened[0] ?? null };
    const links = [];
    const node = {
        seen: [],
        holding: new Set(),
        hello: () => accepted(),
        answer: ({ what }) => (what === Rfed.PATH.CHANNEL_PULL || what === Rfed.PATH.DISTRO_PULL ? [true, [], false] : [true]),
        /** What the node took on link `i`, in order. */
        on: (i) => node.seen.filter((x) => x.link === i).map((x) => x.what),
    };
    class PairLink extends Link {
        constructor() {
            super();
            const { a, b } = linkPair();
            const index = links.length;
            a.status = Link.PENDING;
            a.establish = (destination) => { a.attempt = { destination, maxRequestSize: a.maxRequestSize }; };
            const take = b.onPacket.bind(b);
            b.onPacket = (packet) => {
                if (packet.context === Packet.LINKIDENTIFY) node.seen.push({ link: index, what: "identify" });
                take(packet);
            };
            b.on("request", async ({ requestId, path, data }) => {
                const entry = { link: index, what: pathOf(path), data, caller: b.remoteIdentity?.hash?.toString("hex") ?? null };
                node.seen.push(entry);
                const answer = await (entry.what === Rfed.PATH.HELLO ? node.hello(entry) : node.answer(entry));
                if (answer !== undefined && a.status !== Link.CLOSED && b.status !== Link.CLOSED) b.sendResponse(requestId, answer);
            });
            links.push(a);
            return a;
        }
    }
    const log = { log: [], warn: [], error: [] };
    const console_ = {
        log: (...a) => log.log.push(a.join(" ")),
        warn: (...a) => log.warn.push(a.join(" ")),
        error: (...a) => log.error.push(a.join(" ")),
    };
    const channelRows = channels.map((name) => ({ channelName: name, channelHash: Buffer.from(name.padEnd(16, "_")).toString("hex"), isSubscribed: true }));
    const ChannelStore = {
        getAll: () => channelRows,
        get: (name) => channelRows.find((c) => c.channelName === name) ?? null,
        getByHash: (hash) => channelRows.find((c) => c.channelHash === hash) ?? null,
        moveToNode: () => 0,
    };
    const ActiveTab = { held };
    const DistroManager = { has: distro };
    const IdMgr = { id: Identity.create() };
    const clock = { now: 1_800_000_000_000 };
    const noTimers = () => assert.fail("no timer may be started on the persistent-link paths (DESIGN_PRINCIPLES §3)");
    const env = {
        ...APP_CONSTS, Link: PairLink, IdMgr, ActiveTab, DistroManager, ChannelStore, Rfed, rfedRequestTimeoutMs,
        MsgPack, Buffer, Date: { now: () => clock.now }, console: console_, setTimeout: noTimers, setInterval: noTimers,
    };
    const calls = [];
    const destinations = [];
    // The connection's one exchange interface; a test takes it down.
    const exchange = { isDown: false };
    const self = {
        ...withoutBackup(),
        _rns: { interfaces: [exchange] },
        _cfg: { rfedNodeHash: "c".repeat(32) },
        _rfedLinks: new Map(),
        _rfedLinkPromises: new Map(),
        _rfedLinkState: new Map(),
        _rfedPending: new Map(),
        _rfedServiceReady: new Set(["link"]),
        _rfedServiceWaiters: new Map(),
        _rfedReopenArmed: new Set(),
        _rfedLinkGeneration: 0,
        _rfedOpenedChannelHashes: new Set(channelRows.filter((c) => opened.includes(c.channelName)).map((c) => c.channelHash)),
        _rfedPullState: new Map(),
        _rfedSubscriptionPromises: new Map(),
        _rfedHello: null,
        _rfedHelloRun: null,
        _rfedHelloParked: null,
        // The backup the home node names (rfed_backup_app.test.mjs): not this file's.
        _askHomeForBackup: async () => {},
        _rfedHelloAgainInFlight: null,
        _rfedForgetting: null,
        _distroUploads: new DistroUploads(),
        channelOnScreen: () => screen.name,
        _propLink: null,
        _onMsg: [],
        _getRfedDest: () => { destinations.push("link"); return {}; },
        _onRfedLinkPush: () => {},
        _handleChannelPacket: () => true,
        _ensureChannelSubscribed: async () => {},
        // What follows an accepted hello, recorded.
        _runAfterHello: async (link, hello, comingUp) => { calls.push(`hello run on ${links.indexOf(link)}${comingUp ? ", coming up" : ""}`); },
        _sendDistroOutbox: async (link, trigger) => { calls.push(`distro outbox on ${links.indexOf(link)} (${trigger})`); },
        _pullDistroMessages: async () => { calls.push("distro-pull"); return []; },
        _fetchPropagatedMessages: () => { calls.push("prop-fetch"); },
        _redrivePropagationLink: () => { calls.push("prop-redrive"); },
    };
    for (const signature of PERSISTENT_METHODS) self[methodName(signature)] = compileMethod(signature, env)(self);
    /** The next hello the node takes is held until `release(answer)` (accepted, unless given). */
    const holdHello = () => {
        let release;
        const gate = new Promise((resolve) => { release = resolve; });
        const answer = node.hello;
        node.hello = (entry) => {
            node.hello = answer;
            node.holding.add(entry.link);
            return gate.then((value) => { node.holding.delete(entry.link); return value; });
        };
        return { release: (value = accepted()) => release(value) };
    };
    /** Complete the handshake of `link` (Link.validateProof's outcome), then
     *  wait until its hello is answered and read: up (accepted), closed (not
     *  accepted), or held by the node (holdHello). */
    const establish = async (link) => {
        const i = links.indexOf(link);
        link.status = Link.ACTIVE;
        link.emit("established");
        await until(() => link.status === Link.CLOSED || self._rfedLinks.get("link") === link || node.holding.has(i),
            `link ${i}: its hello answered and read, or held`);
        await settle();
    };
    /** Close `link` the way the watchdog (TIMEOUT) or the peer's LINKCLOSE (DESTINATION_CLOSED) does. */
    const closeUnder = async (link, reason) => {
        link.status = Link.CLOSED;
        link.closeReason = reason;
        link._linkClosed();
        await settle();
    };
    /** A connected client whose rfed.link is up: its hello accepted. */
    const up = async () => {
        const pending = self._ensureRfedLink();
        await establish(links.at(-1));
        return pending;
    };
    return { self, links, node, calls, log, env, exchange, ActiveTab, DistroManager, ChannelStore, channelRows, screen, clock, IdMgr,
        destinations, holdHello, establish, closeUnder, up };
}

/** The shipped run after a hello on `c` (in place of the recorded one), with
 *  the Distro's announce never due again and an unregistration recorded. */
function withRealRun(c) {
    for (const signature of HELLO_RUN_METHODS) c.self[methodName(signature)] = compileMethod(signature, c.env)(c.self);
    Object.assign(c.self, {
        _distroAnnounceDue: () => null,
        _unregisterDistroAt: async (distro) => { c.calls.push(`unregister ${distro.slice(0, 2)}`); return true; },
    });
}

test("an established rfed.link that closes under us re-opens exactly once", async () => {
    const c = makePersistent();
    const first = await c.up();
    assert.equal(c.self._rfedReopenArmed.has("link"), true, "armed by its hello's acceptance");

    await c.closeUnder(first, Link.TIMEOUT);
    assert.equal(c.links.length, 2, "one re-open, on the close event");
    assert.equal(c.links[1].status, Link.PENDING);
    assert.equal(c.self._rfedReopenArmed.has("link"), false, "the one-shot flag is consumed");
    assert.ok(c.log.error.some((l) => /timed out/.test(l)), "a TIMEOUT close is logged as an error, so the re-open does not hide it");

    // The re-open never establishes (a lost LINKREQUEST): nothing re-tries it.
    await c.closeUnder(c.links[1], Link.TIMEOUT);
    assert.equal(c.links.length, 2, "a failed re-open is not retried");
    assert.equal(c.self._rfedPending.get("link")?.label, "rfed.link re-open", "it is parked for the next rfed.link announce");

    // The announce re-drives it, once.
    c.self._rfedRunPending("link");
    await settle();
    assert.equal(c.links.length, 3);
    c.self._rfedRunPending("link");
    await settle();
    assert.equal(c.links.length, 3, "the parked intent is consumed");

    // That one comes up (armed again) and is closed by the node: one more.
    await c.establish(c.links[2]);
    await c.closeUnder(c.links[2], Link.DESTINATION_CLOSED);
    assert.equal(c.links.length, 4, "a LINKCLOSE from the node re-opens it once too");
    await c.closeUnder(c.links[3], Link.TIMEOUT);
    assert.equal(c.links.length, 4);
});

test("a close this client made never re-opens the link", async () => {
    const c = makePersistent();
    const link = await c.up();
    link.close(); // INITIATOR_CLOSED: disconnect(), or a refusal teardown
    await settle();
    assert.equal(link.closeReason, Link.INITIATOR_CLOSED);
    assert.equal(c.links.length, 1, "not re-opened");
    assert.equal(c.self._rfedReopenArmed.has("link"), false, "and disarmed until an explicit event");
});

test("a tab that lost the lock, or a disconnected client, re-opens nothing", async () => {
    // TabLock takeover: ActiveTab._takenOver runs disconnect(), which clears
    // _rfedLinks before the close events run, and the lock is gone.
    const taken = makePersistent();
    const link = await taken.up();
    taken.ActiveTab.held = false;
    await taken.closeUnder(link, Link.TIMEOUT);
    assert.equal(taken.links.length, 1, "another tab owns the identity: it must keep rfed's one binding");

    const stopped = makePersistent();
    const old = await stopped.up();
    stopped.self._rfedLinks.clear(); // disconnect()
    await stopped.closeUnder(old, Link.TIMEOUT);
    assert.equal(stopped.links.length, 1, "a link disconnect() dropped is not the current one");

    const gone = makePersistent();
    const last = await gone.up();
    gone.self._rns = null;
    await gone.closeUnder(last, Link.TIMEOUT);
    assert.equal(gone.links.length, 1);
});

test("rfed.link is held while a node is configured, whatever the device has there; with none, a close re-opens nothing", async () => {
    // RFed.md §3: the device's one link at its node carries everything, and
    // the node pushes on it what arrives for the device's own address as
    // well as its channels and its distro (§3.4, §8). Until RFed version 3
    // it was held only while an opened channel or the distro was bound to it.
    const bare = makePersistent({ channels: [], opened: [], distro: false });
    await bare.closeUnder(await bare.up(), Link.TIMEOUT);
    assert.equal(bare.links.length, 2, "no channel and no distro: re-opened once all the same");

    const none = makePersistent();
    const link = await none.up();
    none.self._cfg.rfedNodeHash = ""; // no node configured any more
    await none.closeUnder(link, Link.TIMEOUT);
    assert.equal(none.links.length, 1, "nothing is bound to rfed.link without a node");
    assert.equal(none.self._redriveRfedLink("link", "visible"), false, "and no event brings it back");
});

test("a refusal does not loop: a hello or a request refused no_identity closes the link, and the next link waits for an explicit event", async () => {
    // RFed.md §3.1: "A device that is answered no_identity closes the link.
    // That attempt has failed." The close is ours (Link.md "Identify"), so it
    // re-opens nothing.
    const c = makePersistent();
    c.node.hello = () => [false, Rfed.REASON.NO_IDENTITY];
    c.self._ensureRfedLink().catch(() => {});
    const [first] = c.links;
    await c.establish(first);
    assert.equal(first.status, Link.CLOSED);
    assert.equal(first.closeReason, Link.INITIATOR_CLOSED);
    assert.equal(c.links.length, 1, "no establish, refuse, close loop");
    assert.equal(c.self._rfedReopenArmed.has("link"), false);

    // A new explicit event (the page becomes visible): exactly one new link,
    // whose own refusal again ends there.
    c.self._onPageResume("visible");
    await settle();
    assert.equal(c.links.length, 2, "one attempt for the event");
    await c.establish(c.links[1]);
    assert.equal(c.links[1].status, Link.CLOSED);
    await settle();
    assert.equal(c.links.length, 2, "and nothing after its refusal");

    // A request refused on a link that is up, as ERROR_NO_IDENTITY on a
    // channel pull was before RFed version 3: the same.
    const d = makePersistent();
    d.node.answer = ({ what }) => (what === Rfed.PATH.CHANNEL_PULL ? [false, Rfed.REASON.NO_HELLO] : [true]);
    const link = await d.up();
    await assert.rejects(d.self.pullChannel("general"), /channel pull: refused: no_hello/);
    await settle();
    assert.equal(link.status, Link.CLOSED, "torn down");
    assert.equal(link.closeReason, Link.INITIATOR_CLOSED);
    assert.equal(d.links.length, 1, "not re-opened");
    assert.equal(d.self._rfedReopenArmed.has("link"), false);
    assert.ok(d.log.warn.some((l) => /channel\/pull refused no_hello: tearing down the link link/.test(l)), "said");
    d.self._onPageResume("visible");
    await settle();
    assert.equal(d.links.length, 2, "the next explicit event opens the next");
    await d.establish(d.links[1]);
    assert.deepEqual(d.node.on(1), ["identify", "/hello"], "which identifies and says hello afresh");
    assert.equal(d.self._rfedLinks.get("link"), d.links[1]);
});

test("a new rfed.link says only its hello: nothing is re-bound, and nothing is pulled but what the hello's answer lists", async () => {
    // Until RFed version 3 every new link re-sent /propagation/stream/open
    // and /channel/stream/open for every opened channel, then pulled the
    // distro and the channel on screen (the phones' per-screen pull: Android
    // LaunchedEffect(rfedLinkGeneration), iOS .task(id: rfedLinkGeneration)).
    // Now the node holds what the device has there, and the hello's answer
    // lists it, with what waits (RFed.md §3.2): the run after it sends only
    // the differences and pulls only what is listed (_runAfterHello).
    const c = makePersistent({ channels: ["alpha", "beta", "gamma"], opened: ["alpha", "beta"], distro: true });
    c.screen.name = "beta";
    const first = await c.up();
    assert.deepEqual(c.node.on(0), ["identify", "/hello"], "no binding, and no pull of the channel on screen or of the distro");
    assert.deepEqual(c.calls, ["hello run on 0, coming up"], "its answer goes to the run after the hello");
    assert.equal(c.self._rfedLinkGeneration, 1);

    // The link dies and is re-opened: the same on the new one.
    await c.closeUnder(first, Link.TIMEOUT);
    await c.establish(c.links[1]);
    assert.deepEqual(c.node.on(1), ["identify", "/hello"]);
    assert.deepEqual(c.calls, ["hello run on 0, coming up", "hello run on 1, coming up"]);
    assert.equal(c.self._rfedLinkGeneration, 2);
});

test("a link that closes before its hello is answered never counts as up: nothing runs after it, its re-open waits for the next announce, and the link that comes back says its own hello", async () => {
    const c = makePersistent();
    const first = await c.up();
    c.holdHello();
    await c.closeUnder(first, Link.TIMEOUT); // re-opened once
    assert.equal(c.links.length, 2);
    await c.establish(c.links[1]); // its hello is held at the node
    assert.deepEqual(c.node.on(1), ["identify", "/hello"]);
    await c.closeUnder(c.links[1], Link.TIMEOUT); // and it closes before the answer
    await settle();
    assert.deepEqual(c.calls, ["hello run on 0, coming up"], "the first link's run only");
    assert.equal(c.self._rfedLinkGeneration, 1, "no new generation");
    assert.equal(c.links.length, 2, "not re-opened at once: it was never up");
    assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_FAILED, "that attempt failed");
    assert.equal(c.self._rfedPending.get("link")?.label, "rfed.link re-open", "parked for the next rfed.link announce");

    c.self._rfedRunPending("link");
    await settle();
    assert.equal(c.links.length, 3);
    await c.establish(c.links[2]);
    assert.deepEqual(c.node.on(2), ["identify", "/hello"]);
    assert.deepEqual(c.calls, ["hello run on 0, coming up", "hello run on 2, coming up"]);
});

test("every explicit open pulls one page, whatever this link pulled already; a new rfed.link pulls no channel itself", async () => {
    // Android and iOS pull when the channel screen opens (their per-screen
    // generation guard starts empty on each open: ConversationScreen.kt:603-615,
    // ConversationView.swift:596-612). The pull a new link made of the
    // channel on screen is gone with RFed version 3: what waits under each
    // channel is the hello's to list, and the run after it pulls that.
    const c = makePersistent({ channels: ["general"], opened: [] });
    const pulls = [];
    c.self.pullChannel = async (name) => { pulls.push(name); };
    const hash = c.channelRows[0].channelHash;
    c.self._rfedLinkGeneration = 1;
    c.self._rfedPullState.set(hash, { inFlight: false, morePending: false, gen: 1 });
    await c.self.openChannel("general");
    await c.self.openChannel("general");
    assert.deepEqual(pulls, ["general", "general"], "one page on each open, though this link pulled it already");
    assert.equal(c.self._rfedOpenedChannelHashes.has(hash), true);

    pulls.length = 0;
    c.screen.name = "general";
    await c.up();
    assert.deepEqual(pulls, [], "the link's coming up pulls nothing itself, not even the channel on screen");
    assert.deepEqual(c.calls, ["hello run on 0, coming up"], "what waits is its hello's to list, and the run's to pull");
});

test("a channel pull is one at a time and one page: its more is recorded for \"Load earlier messages\", never followed", async () => {
    // RFed.md §4.4, §3.5: /channel/pull answers a page, [true, [post, ...],
    // more]; the client shows a "load more" control while more is true;
    // Android and iOS page channel history by hand. Until 2026-09-30 the web
    // followed more_pending on its own and drained the whole deferred queue.
    const c = makePersistent({ channels: ["general"] });
    c.self.channelPullState = compileMethod("channelPullState(channelName)", c.env)(c.self);
    const [row] = c.channelRows;
    const channelHash = Buffer.from(row.channelHash, "hex");
    const page = (n, more) => [true, [Buffer.from(`post-${n}`)], more];
    const answers = [page(1, true), page(2, false)];
    const asked = [];
    let release;
    c.self._rfedRequest = async (path, packed) => {
        asked.push([path, Rfed.decode(packed)]);
        if (!release) await new Promise((r) => { release = r; });
        return answers.shift();
    };
    const handled = [];
    c.self._handleChannelPacket = (data) => {
        assert.ok(Buffer.from(data).subarray(0, 16).equals(channelHash), "handled in the wire form channel | post");
        handled.push(Buffer.from(data).subarray(16).toString());
        return true;
    };
    const events = [];
    c.self._onMsg.push((ev, name) => events.push(`${ev.kind} ${name}`));
    c.self._rfedLinkGeneration = 3;
    assert.deepEqual(c.self.channelPullState("general"), { inFlight: false, morePending: false }, "nothing known before a pull");

    const first = c.self.pullChannel("general");
    const second = c.self.pullChannel("general");
    assert.deepEqual(c.self.channelPullState("general"), { inFlight: true, morePending: false });
    await settle();
    assert.equal(asked.length, 1, "a pull while one is in flight sends nothing");
    assert.equal(asked[0][0], Rfed.PATH.CHANNEL_PULL);
    assert.ok(Buffer.from(asked[0][1]).equals(channelHash), "its data is the channel, bin(16)");
    release();
    assert.equal(await first, true, "the node holds more");
    await second;
    await settle();
    assert.equal(asked.length, 1, "and nothing pulls it on its own: the next page is the user's");
    assert.deepEqual(handled, ["post-1"]);
    assert.deepEqual(c.self.channelPullState("general"), { inFlight: false, morePending: true }, "what the control shows");
    assert.equal(c.self._rfedPullState.get(row.channelHash).gen, 3, "the generation it was pulled on");
    assert.deepEqual(events, ["channel-pull-start general", "channel-pull-complete general"]);

    // "Load earlier messages": the next page, which is the last.
    assert.equal(await c.self.pullChannel("general"), false);
    await settle();
    assert.equal(asked.length, 2);
    assert.deepEqual(handled, ["post-1", "post-2"]);
    assert.deepEqual(c.self.channelPullState("general"), { inFlight: false, morePending: false });

    // A pull that fails, or is answered with no page, leaves what the last completed one said.
    c.self._rfedPullState.set(row.channelHash, { inFlight: false, morePending: true, gen: 3 });
    c.self._rfedRequest = async () => { throw new Error("/channel/pull: the link closed before a response"); };
    await assert.rejects(c.self.pullChannel("general"));
    assert.deepEqual(c.self.channelPullState("general"), { inFlight: false, morePending: true });
    c.self._rfedRequest = async () => [false, Rfed.REASON.INVALID];
    await assert.rejects(c.self.pullChannel("general"), /channel pull: refused: invalid/);
    assert.deepEqual(c.self.channelPullState("general"), { inFlight: false, morePending: true });
    assert.deepEqual(handled, ["post-1", "post-2"]);
});

test("rfed.link refuses a push larger than a message at LXMF's delivery limit, and takes one that size", async () => {
    // The arithmetic of RFED_LINK_MAX_REQUEST_SIZE, rebuilt from real bytes:
    // a packed LXMF of exactly LXMF's delivery limit, in the propagation form
    // rfed pushes (dest | Identity.encrypt(rest)), inside the request rfed
    // builds (rmpv: fixarray, f64 timestamp, bin(16) path hash, bin(data)).
    const limit = LXMRouter.DELIVERY_LIMIT * 1000;
    assert.equal(limit, 1_000_000);
    const recipient = Identity.create();
    const packed = Buffer.alloc(limit, 7);
    const blob = Buffer.concat([packed.subarray(0, 16), recipient.encrypt(packed.subarray(16))]);
    assert.equal((limit - 16) % 16, 0, "a whole number of blocks: PKCS7 adds a full block, the most it adds");
    assert.equal(blob.length, limit + LXMF_PROPAGATION_FORM_OVERHEAD, "32 key + 16 IV + 32 HMAC + 16 padding");
    const f64 = Buffer.alloc(9); f64[0] = 0xcb; f64.writeDoubleBE(Date.now() / 1000, 1);
    const bin32 = Buffer.alloc(5); bin32[0] = 0xc6; bin32.writeUInt32BE(blob.length, 1);
    const request = Buffer.concat([Buffer.from([0x93]), f64, Buffer.from([0xc4, 16]), Buffer.alloc(16, 1), bin32, blob]);
    assert.equal(request.length, APP_CONSTS.RFED_LINK_MAX_REQUEST_SIZE, "the largest legitimate push, to the byte");
    assert.equal(APP_CONSTS.RFED_LINK_MAX_REQUEST_SIZE, 1_000_129);

    // Every rfed.link carries it from before its first packet. The client's
    // other links (the propagation link, delivery links) take no requests
    // and keep the reference default, no limit; in RFed version 3 there is
    // no other RFed link.
    const c = makePersistent();
    c.self._ensureRfedLink();
    assert.equal(c.links[0].maxRequestSize, 1_000_129);
    assert.equal(c.links[0].attempt.maxRequestSize, 1_000_129, "set before establish() sends the LINKREQUEST");
    assert.equal(new Link().maxRequestSize, null, "the reference default");
});

test("an exchange outage that times out rfed.link: nothing starts while it is down, and its return re-opens the link once, whose hello lists what waits", async () => {
    // Review of 2026-09-30: the re-open after the TIMEOUT went out while the
    // exchange was down, its LINKREQUEST was lost (PostInterface.sendData),
    // and the failed attempt was parked for an rfed.link announce that comes
    // every 6 h, while the intent expires in 45 min. A visible, idle tab
    // then got no live channel or distro pushes until the user did something.
    const c = makePersistent({ distro: true });
    // The exchange as PostInterface presents it: isDown, and "up"/"down" events.
    const iface = new EventTarget();
    iface.on = (type, fn) => iface.addEventListener(type, () => fn());
    c.self._rns.interfaces = [iface];
    const exchange = (up) => {
        iface.isDown = !up;
        iface.dispatchEvent(new Event(up ? "up" : "down"));
    };
    Object.assign(c.self, { _setStatus() {}, _onExchangeRegistered() {}, _onPacketsLost() {}, _sendDistroNeverLeft() {} });
    compileMethod("_followExchange(iface)", c.env)(c.self)(iface);
    exchange(true); // the connection's first "up"

    const first = await c.up();
    c.calls.length = 0;
    exchange(false);
    c.self._onPageResume("visible"); // the link is still up, the exchange is not
    await settle();
    assert.deepEqual(c.calls, [], "no hello again and no fetch, whose requests the down exchange would lose");
    assert.deepEqual(c.node.on(0), ["identify", "/hello"], "nothing went on the link");
    await c.closeUnder(first, Link.TIMEOUT); // the keepalive watchdog
    assert.equal(c.links.length, 1, "no LINKREQUEST into a down exchange: it would be lost, and the doomed attempt would swallow the exchange's return");
    assert.equal(c.self._rfedPending.has("link"), false, "and nothing parked for an announce hours away");
    assert.ok(c.log.log.some((l) => /so is the exchange/.test(l)), "it says why");

    // The page comes online first; the exchange is still down (its own check() decides).
    c.self._onPageResume("online");
    await settle();
    assert.equal(c.links.length, 1, "still nothing while it is down");

    exchange(true); // the exchange is back
    await settle();
    assert.equal(c.links.length, 2, "one re-open on the exchange's return");
    exchange(true);
    await settle();
    assert.equal(c.links.length, 2, "an up with no down before it is not a return");
    await c.establish(c.links[1]);
    assert.deepEqual(c.node.on(1), ["identify", "/hello"], "the new link identifies and says hello: its answer lists what the node deferred during the outage,");
    assert.deepEqual(c.calls.filter((x) => !x.startsWith("prop-")), ["hello run on 1, coming up"], "which the run after it pulls");
    assert.equal(c.self._rfedReopenArmed.has("link"), true, "and is armed for its own next close");
});

test("a late close of an attempt disconnect() dropped leaves the newer attempt, its state and what it holds alone", async () => {
    // disconnect() clears _rfedLinks and _rfedLinkPromises but closes only
    // the links in _rfedLinks: one still establishing fails later, on its
    // own establishment timeout, possibly after reconnect() started the next.
    const disconnect = (c) => {
        c.self._rfedLinks.clear(); c.self._rfedLinkPromises.clear(); c.self._rfedSubscriptionPromises.clear(); c.self._rfedHello = null;
    };

    const c = makePersistent();
    c.self._ensureRfedLink().catch(() => {});
    disconnect(c);
    const next = c.self._ensureRfedLink();
    await c.closeUnder(c.links[0], Link.TIMEOUT); // the dropped attempt times out
    assert.equal(c.self._rfedLinkPromises.get("link"), next, "the newer attempt is still the one in flight");
    assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_ESTABLISHING, "and its state is its own");
    assert.equal(c.self._redriveRfedLink("link", "online"), false, "so an event starts no second link beside it");
    assert.equal(c.links.length, 2);
    await c.establish(c.links[1]);
    assert.equal(await next, c.links[1]);

    // The newer link is up, with what its hello listed, when the dropped one times out.
    const b = makePersistent();
    b.self._ensureRfedLink().catch(() => {});
    disconnect(b);
    const live = await b.up();
    const channelHash = b.channelRows[0].channelHash;
    b.self._rfedSubscriptionPromises.set(channelHash, Promise.resolve()); // what the live link's hello listed
    const liveUpload = b.self._distroUploads.track("a Distro Sync on the live link", live);
    const staleUpload = b.self._distroUploads.track("a Distro Sync on the dropped attempt", b.links[0]);
    await b.closeUnder(b.links[0], Link.TIMEOUT);
    assert.equal(b.self._rfedLinks.get("link"), live);
    assert.equal(b.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_ESTABLISHED);
    assert.ok(b.self._rfedSubscriptionPromises.has(channelHash),
        "its subscriptions are kept: dropping them would ask /channel/subscribe again of a node whose hello listed them");
    assert.equal(b.self._rfedHello?.link, live, "and its hello, from which its renewal is reckoned (§10)");
    assert.equal(liveUpload.settled, null, "a Distro Sync waiting on the live link waits on");
    assert.equal(staleUpload.settled, "lost", "one on the dropped attempt is decided lost");
    assert.equal(b.links.length, 2, "and nothing re-opens");
});

test("a distro pull that fails on a dead rfed.link parks the link's re-open, and the link that comes back says the hello whose run pulls the distro", async () => {
    const DISTRO = "d4".repeat(16);
    const c = makePersistent({ opened: [], distro: true });
    c.DistroManager.lxmfDeliveryHash = DISTRO;
    withRealRun(c);
    Object.assign(c.self, { _distroPullInFlight: null, _handleDistroBlob: () => true });
    c.self._pullDistroMessages = compileMethod("async _pullDistroMessages()", c.env)(c.self);
    // The node holds the registration and its announce, and a message waits under the distro.
    c.node.hello = () => accepted({ distros: [[Buffer.from(DISTRO, "hex"), true]], waiting: [[Buffer.from(DISTRO, "hex"), 1]] });

    const pull = c.self._pullDistroMessages();
    await until(() => c.links.length === 1, "the link the pull opens");
    await c.closeUnder(c.links[0], Link.TIMEOUT); // the LINKREQUEST or its proof was lost
    assert.deepEqual(await pull, []);
    assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_FAILED);
    assert.equal(c.self._rfedPending.get("link")?.label, "rfed.link re-open",
        "the link's re-open is parked, whose hello lists what waits");
    assert.equal(c.self._rfedPending.has("distro.register"), false, "not a pull parked under a key no request fails on");

    c.self._rfedRunPending("link"); // the rfed.link announce
    await settle();
    assert.equal(c.links.length, 2, "one attempt");
    await c.establish(c.links[1]);
    await until(() => c.node.on(1).includes(Rfed.PATH.DISTRO_PULL), "the distro pulled on the new link");
    assert.deepEqual(c.node.on(1), ["identify", "/hello", "/distro/pull"],
        "its hello lists a message waiting under the distro, and the run after it pulls the distro on that link");
});

// ── The distro registration rides on rfed.link ────────────────────────────
//
// /distro/register (RFed.md §5.1) travels on rfed.link, whose state is keyed
// "link". Until 2026-09-30 _registerDistro parked itself only when
// "distro.register" had FAILED, a state no mapped request sets, so a
// registration that failed on a dead rfed.link was lost for the session.
// Now the link's re-open is parked (the one intent per key the pull and the
// persistent link park too). Until RFed version 3 a registration not yet
// answered yes was owed, and every new rfed.link sent it once; now the
// hello's answer says whether the node holds it (§3.2, list 2), and the run
// after a hello that lists none registers it (_distroAtHello): never again
// at once (§3), and never two at once on one link.

const DISTRO_A = "a1".repeat(16);
const DISTRO_B = "b2".repeat(16);
const DISTRO_BY_KEY = new Map([[0xa1, DISTRO_A], [0xb2, DISTRO_B]]);

/** A Distro identity of `hash`: its stub public key says which distro it is. */
const distroIdentity = (hash) => ({ getPublicKey: () => Buffer.alloc(64, parseInt(hash.slice(0, 2), 16)), sign: () => Buffer.alloc(64, 7) });

/**
 * The real _registerDistro on a makePersistent client holding a distro, and
 * a node that keeps what the device is registered under. Each
 * /distro/register travels on rfed.link (opening it if need be) and is
 * answered from `answers`: true (registered), false (refused), or "lost"
 * (the link closes under it, as the keepalive watchdog closes it); a gate in
 * `gates` holds the next answer. The node's hello lists the registrations it
 * holds, and with `waiting` a message waiting under the distro.
 */
function withRegistration(c, { hash = DISTRO_A, waiting = false } = {}) {
    const dm = c.DistroManager;
    dm.has = true;
    dm.hash = hash;
    Object.defineProperty(dm, "lxmfDeliveryHash", { get: () => dm.hash, configurable: true });
    Object.defineProperty(dm, "identity", { get: () => distroIdentity(dm.hash), configurable: true });
    const answers = [];
    const gates = [];
    const registered = new Set();
    c.self._registerDistroInFlight = null;
    c.self._publishDistroAnnounce = async () => { c.calls.push("distro-announce"); return true; };
    c.self._registerDistro = compileMethod("async _registerDistro()", c.env)(c.self);
    const others = c.node.answer;
    c.node.answer = async (entry) => {
        if (entry.what !== Rfed.PATH.DISTRO_REGISTER) return others(entry);
        const distro = DISTRO_BY_KEY.get(Buffer.from(entry.data[0])[0]);
        c.calls.push(`register ${distro.slice(0, 2)} on ${entry.link}`);
        if (gates.length) await gates.shift();
        const answer = answers.shift();
        if (answer === "lost") {
            await c.closeUnder(c.links[entry.link], Link.TIMEOUT);
            return undefined;
        }
        if (answer === true) registered.add(distro);
        return answer === true ? [true] : [false, Rfed.REASON.NOT_ALLOWED];
    };
    c.node.hello = () => accepted({
        distros: [...registered].map((d) => [Buffer.from(d, "hex"), true]),
        waiting: waiting ? [[Buffer.from(dm.hash, "hex"), 1]] : [],
    });
    return { answers, gates, registered, registers: () => c.calls.filter((x) => x.startsWith("register")) };
}

test("a distro registration lost with a dead rfed.link is not lost for the session: the link's re-open is parked, and each new link's hello registers it while the node lists none", async () => {
    const c = makePersistent({ opened: [], distro: true });
    withRealRun(c);
    const r = withRegistration(c, { waiting: true });

    // Startup: the registration opens rfed.link, whose LINKREQUEST is lost.
    const first = c.self._registerDistro();
    await until(() => c.links.length === 1, "the link the registration opens");
    await c.closeUnder(c.links[0], Link.TIMEOUT);
    assert.equal(await first, false);
    assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_FAILED);
    assert.equal(c.self._rfedPending.get("link")?.label, "rfed.link re-open",
        "the link the request travels on is parked for its announce");
    assert.equal(c.self._rfedPending.has("distro.register"), false, "not a key no request fails on");
    assert.deepEqual(r.registers(), [], "nothing was sent");

    // The rfed.link announce brings the link back; its hello lists no
    // registration, so the run after it registers; the node refuses.
    r.answers.push(false);
    c.self._rfedRunPending("link");
    await settle();
    assert.equal(c.links.length, 2, "one attempt");
    await c.establish(c.links[1]);
    await until(() => c.calls.includes("distro-pull"), "the run after the hello");
    assert.deepEqual(r.registers(), ["register a1 on 1"], "the hello lists none: registered, once");
    assert.equal(c.calls.includes("distro-announce"), false, "refused: no announce");
    await settle();
    assert.deepEqual(r.registers(), ["register a1 on 1"], "a refusal is never sent again at once (§3): the next hello that lists none registers it");

    // The node closes that link: re-opened once; the registration is lost with the next one.
    r.answers.push("lost");
    await c.closeUnder(c.links[1], Link.DESTINATION_CLOSED);
    assert.equal(c.links.length, 3);
    await c.establish(c.links[2]);
    await until(() => c.links.length === 4, "the link the registration was lost with, re-opened");
    assert.deepEqual(r.registers(), ["register a1 on 1", "register a1 on 2"]);

    // The next link: answered yes, then the announce, and only then the distro pull.
    r.answers.push(true);
    c.calls.length = 0;
    await c.establish(c.links[3]);
    await until(() => c.calls.includes("distro-pull"), "the distro pulled");
    assert.deepEqual(r.registers(), ["register a1 on 3"]);
    const at = (x) => c.calls.indexOf(x);
    assert.ok(at("register a1 on 3") < at("distro-announce") && at("distro-announce") < at("distro-pull"),
        `registered, then the distro's announce, and only then the distro pull: ${c.calls}`);

    // Every later link: its hello lists the registration, so nothing is registered.
    c.calls.length = 0;
    await c.closeUnder(c.links[3], Link.TIMEOUT);
    await c.establish(c.links[4]);
    await until(() => c.calls.includes("distro-pull"), "the distro pulled");
    assert.deepEqual(r.registers(), [], "registered is registered: the node's hello says so");
});

test("a registration for another distro, asked for while one is in flight, goes after it; a distro given up is not registered at the next link, and its registration there is removed", async () => {
    const c = makePersistent({ opened: [], distro: true });
    const r = withRegistration(c, { hash: DISTRO_A });
    await c.up();
    c.calls.length = 0;
    let release;
    r.gates.push(new Promise((resolve) => { release = resolve; }));
    r.answers.push(true);
    const a = c.self._registerDistro();
    await until(() => r.registers().length === 1, "A's registration at the node");
    c.DistroManager.hash = DISTRO_B; // imported while A's registration is in flight
    const b = c.self._registerDistro();
    const b2 = c.self._registerDistro(); // a second caller for B
    await settle();
    assert.deepEqual(r.registers(), ["register a1 on 0"], "never two registrations at once on one link");
    r.answers.push(false); // B is refused
    release();
    assert.equal(await a, true);
    assert.equal(await b, false, "B's caller is answered by B's own registration, not told A's yes");
    assert.equal(await b2, false);
    assert.deepEqual(r.registers(), ["register a1 on 0", "register b2 on 0"], "B goes once A is answered, once for both callers");

    // The distro is given up before the next link: its hello lists A's
    // registration, which the run removes; nothing is registered.
    withRealRun(c);
    c.DistroManager.has = false;
    c.calls.length = 0;
    await c.closeUnder(c.links[0], Link.TIMEOUT);
    assert.equal(c.links.length, 2, "re-opened once: the link is held while a node is configured");
    await c.establish(c.links[1]);
    await until(() => c.calls.includes("unregister a1"), "the run after the hello");
    assert.deepEqual(r.registers(), [], "nothing is registered for a distro this device no longer holds");
});

// ── A reconnect: each connection registers for itself ─────────────────────
//
// reconnect() is disconnect() + connect() (Settings > Save; a tab that took
// over and gave the identity back). Review of 2026-09-30: disconnect() left
// the stopped connection's registration in flight, so the next connection's
// own joined it and was never sent. The stopped one waited on an rfed.link
// attempt of the stopped interface (disconnect() closes only links that are
// up, and a stopped PostInterface reports nothing lost), failed on that
// attempt's own timeout, and the next connection did not register.

/** The real disconnect() over a makePersistent client. */
function disconnectFor(c) {
    Object.assign(c.self, {
        _annTimer: null, _unhookPageLifecycle() {}, _pendingTickets: new Map(), _pendingPacketHashes: new Map(),
        _pendingTimeouts: new Map(), _rfedUnsubscribes: new Map(), _groupLinks: new Map(), _groupLinkPromises: new Map(),
        _groupPeerReady: new Set(), _groupPeerWaiters: new Map(), _groupPathsRequested: new Set(), _groupFallbacks: new Map(),
        _setStatus() {},
    });
    return compileMethod("disconnect()", { ...c.env, clearInterval() {}, clearTimeout() {} })(c.self);
}

/** connect() as far as these paths read it: a new exchange, the rfed.link announce heard. */
function connectAgain(c) {
    c.self._rns = { interfaces: [{ isDown: false }] };
    c.self._rfedServiceReady.add("link");
}

test("a reconnect while the registration waits for its rfed.link: the new connection sends its own, once", async () => {
    const c = makePersistent({ opened: [], distro: true });
    const r = withRegistration(c);
    // Startup: the registration opens rfed.link, which is still coming up.
    const old = c.self._registerDistro();
    await until(() => c.links.length === 1, "the link the registration opens");
    assert.equal(c.links[0].status, Link.PENDING);

    disconnectFor(c)();
    connectAgain(c);
    r.answers.push(true);
    const fresh = c.self._registerDistro(); // the new connection's (its hello's run, or the user's adopt)
    assert.notEqual(fresh, old, "not joined to the stopped connection's registration");
    await settle();
    assert.equal(c.links.length, 2, "on the new connection's own rfed.link");
    await c.establish(c.links[1]);
    assert.equal(await fresh, true);
    assert.deepEqual(r.registers(), ["register a1 on 1"]);

    // The stopped connection's attempt fails on its own timeout.
    await c.closeUnder(c.links[0], Link.TIMEOUT);
    assert.equal(await old, false);
    assert.equal(c.self._rfedLinks.get("link"), c.links[1], "the new connection's link is untouched");
    assert.equal(c.self._rfedPending.has("link"), false, "and nothing is parked for it");
    assert.deepEqual(r.registers(), ["register a1 on 1"], "registered once");
});

test("a stopped connection's registration that ends after the reconnect touches nothing of the new one", async () => {
    // disconnect() closes the link under the registration: no answer can
    // come, its caller is told it was not registered, and nothing is sent
    // on the new connection, which registers for itself at its own hello.
    const c = makePersistent({ opened: [], distro: true });
    const r = withRegistration(c);
    await c.up();
    c.calls.length = 0;
    let release;
    r.gates.push(new Promise((resolve) => { release = resolve; }));
    r.answers.push(true);
    const old = c.self._registerDistro();
    await until(() => r.registers().length === 1, "the registration at the node");
    disconnectFor(c)();
    connectAgain(c);
    await settle();
    c.calls.length = 0;
    release(); // the node's yes, after its link closed: it reaches no one
    assert.equal(await old, false, "the link closed before the node answered");
    await settle();
    assert.deepEqual(c.calls, [], "and the new connection is left to say hello, register and announce for itself");
    assert.equal(c.self._registerDistroInFlight, null);
    assert.equal(c.links.length, 1, "no link is opened for it on the new connection");

    // A caller for another distro, joined to a registration of the stopped
    // connection: answered false, and nothing is sent for it on the new one.
    const d = makePersistent({ opened: [], distro: true });
    const s = withRegistration(d);
    await d.up();
    let releaseA;
    s.gates.push(new Promise((resolve) => { releaseA = resolve; }));
    s.answers.push(true);
    const a = d.self._registerDistro();
    await until(() => s.registers().length === 1, "A's registration at the node");
    d.DistroManager.hash = DISTRO_B;
    let b = "unanswered";
    d.self._registerDistro().then((answer) => { b = answer; });
    disconnectFor(d)();
    connectAgain(d);
    releaseA();
    assert.equal(await a, false);
    await settle();
    assert.equal(b, false, "the connection it was asked on is gone");
    assert.equal(d.links.length, 1, "no rfed.link is opened for it on the new connection");
    assert.deepEqual(s.registers(), ["register a1 on 0"], "B is the new connection's to register (at its hello)");
    assert.equal(d.self._registerDistroInFlight, null);

    // Failed after the reconnect: what it parks is decided by the stopped
    // connection's link, not by the new connection's rfed.link state.
    const e = makePersistent({ opened: [], distro: true });
    withRegistration(e);
    const stale = e.self._registerDistro();
    await until(() => e.links.length === 1, "the link the registration opens");
    disconnectFor(e)();
    connectAgain(e);
    e.self._ensureRfedLink().catch(() => {}); // the new connection's first attempt (a channel send's)
    await e.closeUnder(e.links[1], Link.TIMEOUT);       // fails, and its caller fails in front of the user
    assert.equal(e.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_FAILED);
    await e.closeUnder(e.links[0], Link.TIMEOUT);       // the stopped connection's attempt times out
    assert.equal(await stale, false);
    assert.equal(e.self._rfedPending.has("link"), false, "the stopped connection's registration parks nothing on the new one");
});

test("a registration whose answer is read after disconnect() tells its caller what the node answered, and touches nothing of the next connection", async () => {
    // Review of 2026-09-30 ("its caller is told what the node answered"),
    // and _registerDistro's own word: it "resolves to whether the node
    // registered it". On a real link disconnect() closes the link under the
    // request and no answer comes (the test above); here the answer is held
    // at the seam the request goes through (_rfedAsk), so the branch that
    // reads an answer after the stop is the one run.
    const c = makePersistent({ opened: [], distro: true });
    withRegistration(c);
    let answer;
    c.self._rfedAsk = (path) => { c.calls.push(`ask ${path}`); return new Promise((resolve) => { answer = resolve; }); };
    const old = c.self._registerDistro();
    assert.deepEqual(c.calls, ["ask /distro/register"]);
    disconnectFor(c)();
    connectAgain(c);
    c.calls.length = 0;
    answer({ ok: true });
    assert.equal(await old, true, "the node registered it");
    await settle();
    assert.deepEqual(c.calls, [], "and nothing is sent on the next connection: no announce");
    assert.equal(c.self._registerDistroInFlight, null);
});

// ── The hello on the link (RFed.md §3.1, §3.2, §10) ───────────────────────
//
// On each new link the device identifies with Reticulum's identify, then
// says /hello [true, nil], and sends nothing else until the node answers.
// The link is up — in _rfedLinks, ESTABLISHED, its promise resolved, a new
// generation — only on [true, ...], the hello's answer read by lib/rfed.js;
// a refusal, an answer of no form the standard gives (the bare true of
// today's protocol among them), or none closes it, as our close: nothing
// re-opens it, and that attempt has failed (§3.1 item 3). A hello renews
// everything the device has at the node (§10): the next request on a link
// whose last accepted hello is a day old goes after a new one.

test("a new rfed.link identifies, then says /hello [true, nil]; the node knows the caller when the hello arrives", async () => {
    const c = makePersistent();
    const link = await c.up();
    assert.deepEqual(c.node.on(0), ["identify", "/hello"], "Reticulum's identify first, then the hello");
    const hello = c.node.seen.find((x) => x.what === Rfed.PATH.HELLO);
    assert.deepEqual(hello.data, [true, null], "active, and no since: this device asks to be served (§3.2)");
    assert.equal(hello.caller, c.IdMgr.id.hash.toString("hex"),
        "Reticulum takes in the identify before the request behind it (§3.1 item 4): the hello finds this device known");
    assert.deepEqual(c.destinations, ["link"], "at the node's rfed.link");
    assert.equal(c.self._rfedLinks.get("link"), link);
});

test("nothing else goes on the link before the hello's answer, and the link is not up before [true, ...]", async () => {
    const c = makePersistent({ distro: true });
    const hold = c.holdHello();
    let settled = null;
    const pending = c.self._ensureRfedLink();
    pending.then(() => { settled = "resolved"; }, () => { settled = "rejected"; });
    const [link] = c.links;
    await c.establish(link);

    // While the node holds the hello, every way something could go on the link:
    const pull = c.self.pullChannel("general"); // a request
    const ask = c.self._rfedAsk(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.channelSubscribe(Buffer.alloc(16, 9), false));
    c.self._onPageResume("visible"); // the page coming back
    assert.equal(c.self._redriveRfedLink("link", "announce"), false, "an announce starts no second link beside it");
    await settle();
    assert.deepEqual(c.node.on(0), ["identify", "/hello"], "only the identify and the hello");
    assert.equal(c.links.length, 1);
    assert.equal(c.self._rfedLinks.has("link"), false, "not up: not in _rfedLinks");
    assert.equal(c.self._rfedCarrier(), null, "so nothing owed to the distro goes on it");
    assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_ESTABLISHING);
    assert.equal(settled, null, "its promise unsettled");
    assert.equal(c.self._rfedLinkGeneration, 0);
    assert.deepEqual(c.calls.filter((x) => x.startsWith("hello run")), [], "nothing runs after a hello not answered");

    // [true, ...]: up, and what waited goes after the answer.
    hold.release(accepted({ vipCost: 5 }));
    assert.equal(await pending, link);
    assert.equal(await pull, false, "an empty page");
    assert.equal((await ask).ok, true);
    assert.equal(c.self._rfedLinks.get("link"), link);
    assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_ESTABLISHED);
    assert.equal(c.self._rfedLinkGeneration, 1, "a new generation");
    assert.equal(c.self._rfedCarrier(), link);
    assert.equal(c.self._rfedHello.link, link);
    assert.equal(c.self._rfedHello.answer.vipCost, 5, "the answer, read by position (lib/rfed.js readHello), is the run's");
    assert.deepEqual(c.calls.filter((x) => x.startsWith("hello run")), ["hello run on 0, coming up"]);
    assert.deepEqual(c.node.on(0).slice(0, 2), ["identify", "/hello"]);
    assert.deepEqual(c.node.on(0).slice(2).sort(), ["/channel/pull", "/channel/subscribe"], "the requests that waited go after the answer");
});

test("a refused hello closes the link, ours: nothing re-opens it, nothing else is sent on it, and the attempt has failed", async () => {
    for (const reason of [Rfed.REASON.NO_IDENTITY, Rfed.REASON.IS_DISTRO, Rfed.REASON.INVALID]) {
        const c = makePersistent();
        c.node.hello = () => [false, reason];
        const outcome = c.self._ensureRfedLink().then(() => "up", (e) => e.message);
        const pull = c.self.pullChannel("general").then(() => "pulled", (e) => e.message);
        const [link] = c.links;
        await c.establish(link);
        assert.match(await outcome, /closed before the node accepted its hello/, reason);
        assert.match(await pull, /closed before the node accepted its hello/, `${reason}: a request waiting for it fails with it, unsent`);
        await settle();
        assert.equal(link.status, Link.CLOSED);
        assert.equal(link.closeReason, Link.INITIATOR_CLOSED, `${reason}: the close is ours`);
        assert.equal(c.links.length, 1, `${reason}: not re-opened`);
        assert.equal(c.self._rfedReopenArmed.has("link"), false);
        assert.equal(c.self._rfedLinks.has("link"), false);
        assert.equal(c.self._rfedLinkState.get("link"), APP_CONSTS.RFED_LINK_FAILED, "that attempt has failed (§3.1 item 3)");
        assert.deepEqual(c.node.on(0), ["identify", "/hello"], "nothing after the hello");
        assert.deepEqual(c.calls, [], "nothing runs after it");
        assert.ok(c.log.warn.some((l) => l.includes(`the hello was not accepted (refused: ${reason})`)), `${reason}: said, with the node's reason`);
    }
});

test("an answer of no form the standard gives is not accepted (today's bare true among them), nor is a hello whose request fails", async () => {
    for (const [answer, why] of [
        [true, "today's bare true"],
        [[true], "[true] with none of the hello's lists"],
        [[false], "a refusal with no reason"],
        [[true, [], [], [], [], -1, null], "a count of held messages that is no uint"],
        [[true, [[Buffer.alloc(15), false]], [], [], [], 0, null], "a channel that is no address"],
    ]) {
        const c = makePersistent();
        c.node.hello = () => answer;
        const outcome = c.self._ensureRfedLink().then(() => "up", (e) => e.message);
        const [link] = c.links;
        await c.establish(link);
        assert.match(await outcome, /closed before the node accepted its hello/, why);
        await settle();
        assert.equal(link.closeReason, Link.INITIATOR_CLOSED, why);
        assert.equal(c.links.length, 1, `${why}: not re-opened`);
        assert.ok(c.log.warn.some((l) => l.includes("the hello was not accepted (unreadable answer")), `${why}: said as unreadable`);
        assert.deepEqual(c.calls, [], why);
    }

    // The hello's own request fails by its own event (the exchange reports
    // its packet lost): no answer, and the link is closed all the same.
    const c = makePersistent();
    const hold = c.holdHello();
    const outcome = c.self._ensureRfedLink().then(() => "up", (e) => e.message);
    const [link] = c.links;
    await c.establish(link);
    const [receipt] = link.pendingRequests;
    link.requestPacketsLost(link.attachedInterface, new Set([receipt.packetHash]), "HTTP 503");
    assert.match(await outcome, /closed before the node accepted its hello/);
    await settle();
    assert.equal(link.closeReason, Link.INITIATOR_CLOSED);
    assert.ok(c.log.warn.some((l) => l.includes("the hello was not accepted (no answer (its packet was lost (HTTP 503)))")), "said");
    hold.release(); // the node's answer, after the link closed: it reaches no one
    await settle();
    assert.equal(c.links.length, 1);
    assert.deepEqual(c.calls, []);
});

test("§10: the next request on a link whose last accepted hello is a day old goes after a new hello on that link", async () => {
    const day = APP_CONSTS.RFED_HELLO_RENEW_MS;
    assert.equal(day, 24 * 3600 * 1000);
    const c = makePersistent();
    const link = await c.up();
    c.calls.length = 0;

    // A day less a millisecond after the hello: the request goes at once.
    c.clock.now += day - 1;
    await c.self.pullChannel("general");
    assert.deepEqual(c.node.on(0), ["identify", "/hello", "/channel/pull"]);

    // A day after it: the hello again first, on the same link, and the request after its answer.
    c.clock.now += 1;
    await c.self.pullChannel("general");
    assert.deepEqual(c.node.on(0), ["identify", "/hello", "/channel/pull", "/hello", "/channel/pull"]);
    assert.equal(c.links.length, 1, "on the link that is up: holding a link renews nothing, a hello does");
    assert.equal(c.self._rfedHello.link, link);
    assert.equal(c.self._rfedHello.at, c.clock.now, "the renewal is now the last accepted hello");
    assert.deepEqual(c.calls, ["hello run on 0"], "its answer is taken as any hello's is, on a link not coming up");
    await c.self.pullChannel("general");
    assert.deepEqual(c.node.on(0).slice(5), ["/channel/pull"], "and the next request goes at once");

    // A renewal the node does not accept closes the link, and the request is not sent.
    c.clock.now += day;
    c.node.hello = () => [false, Rfed.REASON.NO_IDENTITY];
    await assert.rejects(c.self.pullChannel("general"), /\/channel\/pull: the hello before it was not accepted \(refused: no_identity\)/);
    await settle();
    assert.deepEqual(c.node.on(0).slice(6), ["/hello"], "nothing after the refused hello");
    assert.equal(link.status, Link.CLOSED);
    assert.equal(link.closeReason, Link.INITIATOR_CLOSED, "our close");
    assert.equal(c.links.length, 1, "which re-opens nothing");
});

test("the page coming back says the hello again on the link that is up, once for events that come together; its answer is taken, and one not accepted closes the link", async () => {
    const c = makePersistent();
    const link = await c.up();
    c.calls.length = 0;
    c.self._onPageResume("visible");
    c.self._onPageResume("pageshow"); // while the first is on its way: that one
    await until(() => c.calls.includes("hello run on 0"), "the hello again answered");
    assert.deepEqual(c.node.on(0), ["identify", "/hello", "/hello"], "one hello again, on the link that is up, for both events");
    assert.deepEqual(c.calls.filter((x) => !x.startsWith("prop-")), ["hello run on 0"],
        "its answer taken as any hello's is: what it lists waiting is the run's to pull");
    assert.equal(c.links.length, 1);

    // Not accepted: the link is closed, ours, which re-opens nothing.
    c.node.hello = () => [false, Rfed.REASON.NO_IDENTITY];
    c.self._onPageResume("visible");
    await until(() => link.status === Link.CLOSED, "the link closed");
    await settle();
    assert.equal(link.closeReason, Link.INITIATOR_CLOSED);
    assert.equal(c.links.length, 1);
    assert.equal(c.self._rfedReopenArmed.has("link"), false);
    assert.ok(c.log.warn.some((l) => l.includes("RFed hello again (visible) not accepted (refused: no_identity)")), "said");

    // The next event brings the link back, and its own hello lists what waits.
    c.node.hello = () => accepted();
    c.self._onPageResume("online");
    await settle();
    assert.equal(c.links.length, 2);
    await c.establish(c.links[1]);
    assert.ok(c.calls.includes("hello run on 1, coming up"));
});

test("the persistent-link paths schedule nothing", () => {
    for (const signature of PERSISTENT_METHODS.concat(HELLO_RUN_METHODS, ["_hookPageLifecycle()", "_unhookPageLifecycle()",
        "async _pullDistroMessages()", "async _registerDistro()", "_followExchange(iface)"])) {
        assert.doesNotMatch(extractMethod(signature), /setTimeout|setInterval/,
            `${signature}: a re-open, a hello or a pull follows an event, never a clock (DESIGN_PRINCIPLES §3)`);
    }
});

// ── A request unanswered on home's link: close it and link home again, once ──
//
// James, 2026-11-30 ("Yes, fix them"): that day the home node stopped
// answering requests on the links it already held (a channel pull got no
// response within its timeout), while new links worked at once; a page that
// kept its link went without its channels' posts until it was reloaded. A
// request on home's held link that gets no answer within its own timeout,
// the node holding it, closes that link and links home again, once, on that
// event: the request is not sent again, and the next event or the user's
// next action uses the new link. On the link so opened, a request that also
// goes unanswered is handled as before, until a request there other than
// its hello is answered.

/** A client whose home link is up, whose requests time out after `ms`
 *  (their own timeout, rfedRequestTimeoutMs, made short), and whose node
 *  holds every request but the hello and answers none. */
async function upAndUnanswered(ms = 150) {
    const c = makePersistent();
    const first = await c.up();
    c.env.rfedRequestTimeoutMs = () => ms;
    c.node.answer = () => undefined;
    return { c, first };
}

const unanswered = (ms) => (e) => e.unanswered === true && e.message.includes(`no response within ${ms} ms`);

test("a request on home's link that gets no answer within its own timeout closes the link and links home again, once; the request is not sent again", async () => {
    const { c, first } = await upAndUnanswered();
    await assert.rejects(c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.nothing()), unanswered(150),
        "its caller has its failure, as before");
    await until(() => c.links.length === 2, "a new link to home");
    assert.equal(first.status, Link.CLOSED);
    assert.equal(first.closeReason, Link.INITIATOR_CLOSED, "closed by this client");
    assert.ok(c.log.warn.some((l) => l.includes(`${Rfed.PATH.CHANNEL_PULL} got no answer within its timeout — the link is closed and home linked again, once`)));
    await c.establish(c.links[1]);
    assert.equal(c.self._rfedLinks.get("link"), c.links[1], "the new link is up: its hello was accepted");
    assert.deepEqual(c.node.on(0), ["identify", Rfed.PATH.HELLO, Rfed.PATH.CHANNEL_PULL]);
    assert.deepEqual(c.node.on(1), ["identify", Rfed.PATH.HELLO], "the new link said its hello, and nothing was sent again");
    assert.ok(c.calls.includes("hello run on 1, coming up"), "what its hello lists runs as on every new link");
    assert.equal(c.links[1].rfedAfterUnanswered, true, "the link a relink opened");
    assert.equal(c.self._rfedReopenArmed.has("link"), true, "re-armed by its hello's acceptance");
});

test("on the link a relink opened, a request that also goes unanswered is handled as before; one answered there lets it relink once again", async () => {
    const { c } = await upAndUnanswered();
    await assert.rejects(c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.nothing()), unanswered(150));
    await until(() => c.links.length === 2, "the relink");
    await c.establish(c.links[1]);

    await assert.rejects(c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.nothing()), unanswered(150));
    await settle();
    assert.equal(c.links.length, 2, "no second relink");
    assert.equal(c.links[1].status, Link.ACTIVE, "the link stays as it was");
    assert.ok(c.log.warn.some((l) => l.includes(`${Rfed.PATH.CHANNEL_PULL} got no answer on the link opened after one before it; not linked again (handled as before)`)));

    // A request there other than its hello answered: it may relink once again.
    c.node.answer = () => [true];
    await c.self._rfedRequest(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.nothing());
    await settle();
    assert.equal(c.links[1].rfedAfterUnanswered, false);
    c.node.answer = () => undefined;
    await assert.rejects(c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.nothing()), unanswered(150));
    await until(() => c.links.length === 3, "relinked once again");
    assert.equal(c.links[1].status, Link.CLOSED);
});

test("no relink for the backup's link while it serves, a link that is not the held one, an answer that refuses, or a request failed by its link's close", async () => {
    const { c, first } = await upAndUnanswered();
    // The backup serves: the link in use is not home's.
    c.self._rfedUsing = "b".repeat(32);
    c.self._homeRequestUnanswered(first, Rfed.PATH.CHANNEL_PULL);
    c.self._rfedUsing = null;
    // A link the device let go.
    c.self._homeRequestUnanswered({ status: Link.ACTIVE, rfedNode: c.self._cfg.rfedNodeHash }, Rfed.PATH.CHANNEL_PULL);
    await settle();
    assert.equal(c.links.length, 1);
    assert.equal(first.status, Link.ACTIVE);

    // A refusal is an answer.
    c.node.answer = () => [false, "invalid"];
    await c.self._rfedRequest(Rfed.PATH.CHANNEL_SUBSCRIBE, Rfed.nothing());
    await settle();
    assert.equal(c.links.length, 1);
    assert.equal(first.status, Link.ACTIVE);

    // A request the link's close fails is not unanswered: the close's own
    // handling applies (here, its re-open once).
    c.node.answer = () => undefined;
    const failed = assert.rejects(c.self._rfedRequest(Rfed.PATH.CHANNEL_PULL, Rfed.nothing()),
        (e) => e.unanswered === false && e.message.includes("the link closed before a response"));
    await settle();
    await c.closeUnder(first, Link.TIMEOUT);
    await failed;
    assert.ok(!c.log.warn.some((l) => l.includes("got no answer within its timeout")), "no relink");
    assert.ok(c.log.log.some((l) => l.includes("re-opening it once")), "the close's own re-open");
});

test("any request on home's link takes part, whoever sends it: one sent on the link itself, as a Distro Sync or a post is, relinks when unanswered", async () => {
    const { c, first } = await upAndUnanswered();
    const id = first.sendRequestPacked(Rfed.PATH.DISTRO_SYNC, Rfed.nothing(), { timeoutMs: 150 });
    await assert.rejects(first.responseFor(id), unanswered(150));
    await until(() => c.links.length === 2, "the relink");
    assert.ok(c.log.warn.some((l) => l.includes(`${Rfed.PATH.DISTRO_SYNC} got no answer within its timeout`)));
    // The link, not each sender, tells it: _ensureRfedLink listens on every link it opens.
    const ensure = extractMethod("_ensureRfedLink()");
    assert.match(ensure, /link\.on\("unanswered", \(\{ path \}\) => this\._homeRequestUnanswered\(link, path\)\)/);
    assert.match(ensure, /link\.rfedAfterUnanswered && path !== Rfed\.PATH\.HELLO/);
});

test("lib/rns/link.js: a request with no response within its timeout fails marked unanswered; one failed by its link's close is not", async () => {
    const { a, b } = linkPair();
    b.on("request", () => {});   // takes it, answers nothing
    const id = a.sendRequest("/x", null, { timeoutMs: 100 });
    await assert.rejects(a.responseFor(id), unanswered(100));
    const second = a.sendRequest("/x", null, { timeoutMs: 60_000 });
    await settle();
    a.close();
    await assert.rejects(a.responseFor(second), (e) => e.unanswered === false);
});

// ── Home's announce links home again ─────────────────────────────────────────
//
// James, 2026-12-01 ("Yes, fix it"): the node release that night restarted
// the home node; a long-running page tried to re-open rfed.link while the node
// was down, parked the re-open for the node's announce, and that intent
// expired (RFED_PENDING_TIMEOUT_MS, 45 minutes) long before the node announced
// again (every 6 hours). When home's rfed.link announces and the held link to
// home is not up, home is linked again on that announce, whatever the age of
// any intent parked for it; other parked operations still expire.

/** A client whose announce handler is the shipped one, and home's announce (of rfed.link, unless `aspects` says). */
function withAnnounce(c) {
    c.self._catchRfedNodeAnnounce = () => {};
    c.self._markRfedServiceReady = compileMethod("_markRfedServiceReady(aspects, event)", c.env)(c.self);
    return (node = c.self._cfg.rfedNodeHash, aspects = ["link"]) =>
        c.self._markRfedServiceReady(aspects, { announce: { identity: { hash: Buffer.from(node, "hex") } } });
}

/** Home restarts under a link that is up: the link times out, its one re-open finds the node down and is parked. */
async function homeRestarted(c, first) {
    await c.closeUnder(first, Link.TIMEOUT);
    await until(() => c.links.length === 2, "the re-open once");
    await c.closeUnder(c.links[1], Link.TIMEOUT);
    await until(() => c.self._rfedPending.has("link"), "the re-open parked for the announce");
}

test("home's announce links home again when the held link is down, however old the re-open it parked", async () => {
    const c = makePersistent();
    const homeAnnounce = withAnnounce(c);
    const first = await c.up();
    await homeRestarted(c, first);
    c.clock.now += 46 * 60 * 1000;
    homeAnnounce();
    await until(() => c.links.length === 3, "a new link to home on its announce");
    await c.establish(c.links[2]);
    assert.equal(c.self._rfedLinks.get("link"), c.links[2], "home linked again");
    assert.equal(c.self._rfedPending.has("link"), false);
    assert.ok(c.log.log.some((l) => /rfed\.link announced — re-driving rfed\.link re-open, parked 4[67] min ago/.test(l)),
        "the parked re-open is re-driven, whatever its age");
    assert.ok(!c.log.warn.some((l) => l.includes("expired before rfed.link announced again")), "never given up as expired");
});

test("a link that is up is left alone by home's announce, and each announce links once", async () => {
    const c = makePersistent();
    const homeAnnounce = withAnnounce(c);
    const first = await c.up();
    homeAnnounce();
    await settle();
    assert.equal(c.links.length, 1, "nothing opened beside the link that is up");
    assert.equal(first.status, Link.ACTIVE);
    assert.ok(!c.log.log.some((l) => l.includes("announced, and its link is not opened")), "nothing to say of a link that is up");

    // Down, and announced twice while the first announce's link comes up: one link.
    await homeRestarted(c, first);
    homeAnnounce();
    await settle();
    homeAnnounce();
    await settle();
    assert.equal(c.links.length, 3, "one new link for the two announces");
    assert.ok(c.log.log.some((l) => l.includes("rfed.link announced, and its link is not opened: a link to the node is being opened, and its outcome decides")),
        "the second says why it opens nothing");
});

test("other parked operations still expire after 45 minutes; the link's own re-open does not", async () => {
    const c = makePersistent();
    const homeAnnounce = withAnnounce(c);
    const first = await c.up();
    let ran = 0;
    c.self._rfedDeferUntilAnnounce("distro.register", "distro registration", () => { ran++; });
    await homeRestarted(c, first);
    c.clock.now += 46 * 60 * 1000;
    homeAnnounce(c.self._cfg.rfedNodeHash, ["distro", "register"]);
    await settle();
    assert.equal(ran, 0, "past RFED_PENDING_TIMEOUT_MS another operation is given up (PR_NO_PATH)");
    assert.ok(c.log.warn.some((l) => l.includes("distro registration expired before rfed.distro.register announced again")));
    assert.equal(c.links.length, 2, "that announce is not rfed.link's: nothing opened");
    homeAnnounce();
    await until(() => c.links.length === 3, "home's rfed.link announce links home again");
});

test("an announce that cannot open the link says why: no tab holds the identity, or the exchange is down", async () => {
    const c = makePersistent();
    const homeAnnounce = withAnnounce(c);
    const first = await c.up();
    await homeRestarted(c, first);
    c.ActiveTab.held = false;
    homeAnnounce();
    await settle();
    assert.ok(c.log.log.some((l) => l.includes("rfed.link announced, and its link is not opened: this tab does not hold the identity")));
    c.ActiveTab.held = true;
    c.exchange.isDown = true;
    homeAnnounce();
    await settle();
    assert.ok(c.log.log.some((l) => l.includes("link is down, and so is the exchange — its return re-drives the link (announce)")));
    assert.equal(c.links.length, 2, "neither opened a link");
});
