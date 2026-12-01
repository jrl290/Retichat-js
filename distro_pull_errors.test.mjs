// REGRESSION GUARD — do not delete, do not weaken.
//
// `/distro/pull nil` (RFed.md §5.4) is answered with a page, `[true,
// [message, ...], more]` (§3.5), or with a refusal, `[false, reason]`
// (§3.3). Two refusals end the link's standing at the node (§3.1):
// `no_identity`, the node knows no caller on the link, and `no_hello`, it
// holds no accepted hello for it. The device's answer to either is to TEAR
// THE LINK DOWN, so that the next link identifies and says hello afresh: as
// the LXMF reference does for its numeric refusals (LXMF/LXMRouter.py:1525
// message_list_response; LINKIDENTIFY is fire-and-forget). No in-place
// retry (DESIGN_PRINCIPLES §3), and the re-open is disarmed, or a refusal
// that repeats would be an establish, refuse, close loop.
//
// Until 2026-08-17 the node sent nothing at all for an unidentified pull
// and this client had no branch for a refusal, so a refusal was
// indistinguishable from a dead node: a silent 43-49 s timeout per attempt.
// Until the move to version 3 those refusals were the bare integers 0xF0
// and 0xF1; such an answer is now unreadable, said, and closes nothing.
//
// Every other refusal, and every answer that is not the standard's, is
// said and closes nothing. A page that brought something and says more is
// followed by the next once it has been handled; an empty page is not
// followed, whatever it says. No timer: the completed response is the
// event.
//
// This runs the real shipped _pullDistroMessages, _rfedRefusalClosesLink
// and _closeRefusedRfedLink (test_app_source.mjs) against a scripted node.

import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";

import * as msgpack from "./lib/reticulum/msgpack.js";
import * as Rfed from "./lib/rfed.js";
import { constValue, install, methodBody, until, events, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const RFED_LINK_FAILED = constValue("RFED_LINK_FAILED");
const DISTRO = Buffer.alloc(16, 0xd0);
/** A message for the Distro as the node hands it over: its Distro Address, then the rest. */
const message = (text) => Buffer.concat([DISTRO, Buffer.from(text)]);
/** An answer as the link hands it over: packed by the node, decoded by lib/reticulum's msgpack. */
const asSent = (value) => msgpack.decode(msgpack.encode(value));

/**
 * The real pull over rfed.link. `responses` are answered in turn (an Error
 * is thrown by the request, as _rfedRequest rejects); each request waits
 * for `gate()` when one is given.
 */
function makePull({ response, responses = [response], gate = null, linkState = null } = {}) {
    const closed = [];
    const requests = [];
    const asked = events(); // each request, as it is made
    const handled = [];
    const deferred = [];
    const logged = { log: [], warn: [], error: [] };
    const say = (level) => (...args) => logged[level].push(args.map((a) => (a instanceof Error ? `Error: ${a.message}` : String(a))).join(" "));
    const link = { close: () => closed.push("link") };
    const env = {
        DistroManager: { has: true }, Rfed, Buffer, RFED_LINK_FAILED,
        console: { log: say("log"), warn: say("warn"), error: say("error") },
    };
    const self = {
        _rns: { name: "connection 1" },
        _stopReasons: new WeakMap(),
        _rfedRequest: async (path, packed) => {
            requests.push({ path, data: Buffer.from(packed).toString("hex") });
            const held = gate ? gate() : null;
            asked.notify();
            if (held) await held;
            const answer = responses[Math.min(requests.length, responses.length) - 1];
            if (answer instanceof Error) throw answer;
            return asSent(answer);
        },
        _rfedLinks: new Map([["link", link]]),
        _rfedLinkState: new Map(linkState ? [["link", linkState]] : []),
        _rfedReopenArmed: new Set(["link"]),
        _distroPullInFlight: null,
        _rfedDeferUntilAnnounce: (key, what) => deferred.push(`${key}: ${what}`),
        _redriveRfedLink() {},
        // The shipped one is a queue in front of the async _handleDistroBlobNow:
        // it gives a promise of whether the blob was kept.
        _handleDistroBlob: async (hash, blob) => {
            assert.equal(Buffer.from(hash).toString("hex"), Buffer.from(blob).subarray(0, 16).toString("hex"), "handed on under the address it starts with");
            handled.push(Buffer.from(blob).subarray(16).toString());
            return true;
        },
    };
    install(self, env, ["async _pullDistroMessages()", "_rfedRefusalClosesLink(read, what)", "_closeRefusedRfedLink(key, what)"]);
    /** The pull, carrying how it ended (`outcome`: the pull in flight's, set as it starts). */
    const run = () => {
        const pull = self._pullDistroMessages();
        pull.outcome = self._distroPullInFlight?.outcome;
        return pull;
    };
    return { run, closed, requests, asked, handled, deferred, logged, self };
}

test("a pull refused no_identity closes the link it came on, rfed.link, and disarms its re-open", async () => {
    const { run, closed, self, requests, logged } = makePull({ response: [false, "no_identity"] });
    const pull = run();
    const result = await pull;
    assert.deepEqual(result, [], "a refusal yields no messages");
    assert.deepEqual(requests, [{ path: "/distro/pull", data: "c0" }], "`/distro/pull nil`");
    assert.deepEqual(closed, ["link"],
        "the link must be torn down, so the next one identifies and says hello (RFed.md §3.1; LXMF/LXMRouter.py:1525)");
    assert.equal(self._rfedReopenArmed.has("link"), false,
        "and its one-shot re-open is disarmed: a refusal must not become an establish, refuse, close loop (DESIGN_PRINCIPLES §3)");
    assert.equal(pull.outcome.unfinished, "refused: no_identity");
    assert.deepEqual(logged.warn, [
        "[distro] 📬 PULL not answered with a page (refused: no_identity) — nothing handled",
        "[retichat] /distro/pull refused no_identity: tearing down the link link — the next link identifies and says hello",
    ]);
});

test("a pull refused no_hello also closes the link and disarms its re-open", async () => {
    const { run, closed, self } = makePull({ response: [false, "no_hello"] });
    assert.deepEqual(await run(), []);
    assert.deepEqual(closed, ["link"]);
    assert.equal(self._rfedReopenArmed.has("link"), false);
});

test("any other refusal is said, and closes nothing", async () => {
    for (const reason of ["invalid", "failed", "not_registered", "too_many"]) {
        const { run, closed, self, logged } = makePull({ response: [false, reason] });
        const pull = run();
        assert.deepEqual(await pull, [], `${reason}: no messages`);
        assert.deepEqual(closed, [],
            `${reason}: not an identity race — tearing the link down would not help and costs a re-establishment`);
        assert.equal(self._rfedReopenArmed.has("link"), true, `${reason}: the re-open stays armed`);
        assert.equal(pull.outcome.unfinished, `refused: ${reason}`);
        assert.deepEqual(logged.warn, [`[distro] 📬 PULL not answered with a page (refused: ${reason}) — nothing handled`]);
    }
});

test("an answer that is not the standard's is said, never dropped silently, and closes nothing", async () => {
    const cases = [
        [0xF0, "not an array"],                       // an old node's NO_IDENTITY
        [0xF1, "not an array"],                       // an old node's NO_ACCESS
        [true, "not an array"],                       // a bare bool
        [[[], false], "does not start with a bool"],  // the old page [[pairs], more]
        [[false], "a refusal with no reason"],
        [[true, [], "yes"], "not a page"],            // more is not a bool
        [[true, ["not bytes"], false], "not a page"], // an item that is not a bin
    ];
    for (const [answer, why] of cases) {
        const { run, closed, logged, handled } = makePull({ response: answer });
        assert.deepEqual(await run(), [], `${JSON.stringify(answer)}: nothing handed on`);
        assert.deepEqual(handled, []);
        assert.deepEqual(closed, [], `${JSON.stringify(answer)}: closes nothing`);
        assert.deepEqual(logged.warn, [`[distro] 📬 PULL not answered with a page (unreadable answer: ${why}) — nothing handled`],
            `${JSON.stringify(answer)} is said`);
    }
});

test("a served empty page is not treated as an error", async () => {
    const { run, closed, logged, requests } = makePull({ response: [true, [], false] });
    assert.deepEqual(await run(), [], "an empty page yields no messages");
    assert.deepEqual(closed, [], "a successful response must not close the link");
    assert.deepEqual(logged.warn, []);
    assert.deepEqual(logged.error, []);
    assert.equal(requests.length, 1);
});

test("no answer (the request failed by its own events) is said as failed, closes nothing, and a link that never came up is parked for the node's next announce", async () => {
    const failing = makePull({ response: new Error("/distro/pull: no response within 14000 ms (rtt=80ms)") });
    const pull = failing.run();
    assert.deepEqual(await pull, []);
    assert.deepEqual(failing.closed, []);
    assert.deepEqual(failing.logged.error, ["[distro] PULL failed: Error: /distro/pull: no response within 14000 ms (rtt=80ms)"]);
    assert.equal(pull.outcome.unfinished, "failed: /distro/pull: no response within 14000 ms (rtt=80ms)");
    assert.deepEqual(failing.deferred, [], "the link was up: nothing to park");

    const neverUp = makePull({ response: new Error("/distro/pull: RFed link closed before establishment"), linkState: RFED_LINK_FAILED });
    await neverUp.run();
    assert.deepEqual(neverUp.deferred, ["link: rfed.link re-open"], "re-opened by the node's next announce, never by a clock");
});

// ── One pull at a time; more is followed on the response ───────────────────

test("a pull asked for while one is in flight is that pull, not a second request", async () => {
    let release;
    const { self, requests, asked } = makePull({
        responses: [[true, [message("blob-1")], false]],
        gate: () => new Promise((resolve) => { release = resolve; }),
    });
    const first = self._pullDistroMessages();
    const second = self._pullDistroMessages();
    await until(asked.watch, () => release, "the first pull's request, held");
    assert.equal(requests.length, 1, "one /distro/pull on the wire");
    release();
    const [a, b] = await Promise.all([first, second]);
    assert.equal(requests.length, 1, "and none after it");
    assert.equal(a.length, 1);
    assert.deepEqual(b, a, "the second caller gets the first pull's page");
    assert.equal(self._distroPullInFlight, null, "the guard is released when the pull ends");
});

test("a page that brought something and says more is followed by one more pull, once it has been handled", async () => {
    const order = [];
    const { self, requests, handled } = makePull({
        responses: [
            [true, [message("page-1a"), message("page-1b")], true],
            [true, [message("page-2")], false],
        ],
    });
    const handle = self._handleDistroBlob;
    self._handleDistroBlob = (hash, blob) => { order.push(`handled ${Buffer.from(blob).subarray(16)}`); return handle(hash, blob); };
    const request = self._rfedRequest;
    self._rfedRequest = (path, packed) => { order.push(path); return request(path, packed); };
    const got = await self._pullDistroMessages();
    // The pull follows "more" within itself: once it has ended, nothing of it is in flight.
    assert.equal(self._distroPullInFlight, null, "ended, and nothing follows it");
    assert.equal(requests.length, 2, "more: exactly one follow-up");
    assert.deepEqual(requests.map((r) => r.data), ["c0", "c0"], "each `/distro/pull nil`");
    assert.deepEqual(handled, ["page-1a", "page-1b", "page-2"], "each message handled, in order");
    assert.deepEqual(order, ["/distro/pull", "handled page-1a", "handled page-1b", "/distro/pull", "handled page-2"],
        "the next page is asked once this one has been handled");
    assert.deepEqual(got.map((m) => Buffer.from(m).subarray(16).toString()), ["page-1a", "page-1b", "page-2"], "the pull resolves with them");
});

test("a page that brought nothing is not followed, whatever it says", async () => {
    // Finite answers, so that code which did follow would stop and show it.
    const { self, requests } = makePull({ responses: [[true, [], true], [true, [], false]] });
    await self._pullDistroMessages();
    assert.equal(self._distroPullInFlight, null, "ended, and nothing follows it");
    assert.equal(requests.length, 1, "an empty page that says more would repeat the same answer forever");
});

test("the distro pull path schedules nothing", () => {
    assert.doesNotMatch(methodBody("async _pullDistroMessages()"), /setTimeout|setInterval/,
        "the follow-up is on the response, never on a clock");
});
