/**
 * DESIGN_PRINCIPLES §1 for every request to the PHP node (the challenge,
 * the registration, the exchange and the keepalive goodbye): its answer
 * must come within 5 s of its send (Reticulum-post REGISTRATION-STAGE1.md
 * §6). A request with no answer 5 s after it was sent is said, once, as a
 * §1 violation, and an answer that comes later is said with its time: a
 * late success is a failure. The watch decides nothing: the answer, or the
 * request's own failure (the network's, or check()'s abort), decides the
 * request, and a stop ends every watch.
 *
 * Until 2026-10-14 only an answer was timed (PostInterface._answered, when
 * its text arrived), so a request never answered, or one check() aborted,
 * was never said (the review of stage1-sign).
 *
 * lib/post's PostInterface over the scripted PHP node of
 * test_stage1_node.mjs, on lib/reticulum's VirtualClock: a wait is exactly
 * the delay a test injects, and time moves only between steps, once the
 * interface is waiting on the node or on a timer, and the node is not
 * answering anything. Their WebCrypto work (the signature and its check,
 * the token's encryption and decryption) runs for real in between, and
 * takes longer the busier the machine is; virtual time waits for it. The
 * same rule for a request on a link is lib/reticulum's (Reticulum-post
 * js/test/behaviour.test.js).
 *
 * Run: node --test post_interface_answer_rule.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";

import { VirtualClock } from "./lib/reticulum/index.js";
import { PostInterface } from "./lib/post/post_interface.js";
import { signingInterface, stage1Node, useClock, useLog } from "./test_stage1_node.mjs";
import { failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const T0 = 1_790_000_000;

/** Virtual time, and the §1 lines the interface logs, each with the virtual ms (since T0) it was logged at; the rest kept quiet. */
function setUp(t) {
    const clock = new VirtualClock(T0);
    const lines = [];
    useClock(t, clock);
    useLog(t, (level, message) => {
        if (String(message).startsWith("DESIGN_PRINCIPLES §1 violation")) lines.push({ at: Math.round((clock.now() - T0) * 1000), text: message });
    });
    return { clock, lines };
}

/**
 * Wait (for real) until the interface waits on something the test drives:
 * a request the node holds, a timer, or nothing at all once it stopped;
 * the node answers nothing at the moment; and nothing has moved for a few
 * turns. The interface's WebCrypto work (the signature, the token) runs in
 * between, while it waits on nothing; the node's (a registration's
 * signature check and its token's encryption) while it answers. Until
 * then a registration still being answered counted as held, so under load
 * the next timer, its §1 watch, fired before the answer came.
 */
async function settle(clock, node, iface) {
    const probe = () => `${node.requests.length}|${node.requests.filter((r) => r.settled).length}|${node.answering}|${clock.nextDue()}|${iface?.isUp}|${iface?.stoppedReason}`;
    const waiting = () => node.answering === 0
        && (node.requests.some((r) => !r.settled) || clock.nextDue() !== null || iface?.stoppedReason != null);
    let last = probe();
    for (let quiet = 0, i = 0; quiet < 5; i++) {
        if (i > 20000) throw new Error("the interface never settled");
        await new Promise((resolve) => setTimeout(resolve, 0));
        const now = probe();
        quiet = now === last && waiting() ? quiet + 1 : 0;
        last = now;
    }
}

/** Move virtual time on by `seconds`, timer by timer, letting the interface and the node act at each; stop early once `until()` holds. */
async function pass(seconds, { clock, node, iface }, until = () => false) {
    const end = clock.now() + seconds;
    for (;;) {
        await settle(clock, node, iface);
        if (until()) return true;
        const due = clock.nextDue();
        if (due === null || due > end) break;
        clock.set(Math.max(clock.now(), due));
        clock.fireDue();
    }
    clock.set(end);
    await settle(clock, node, iface);
    return until();
}

/**
 * The PHP node: it answers every request at once, as it would, but the
 * first request to `path`, which `script(request, node)` handles (its send
 * time is `request.sentAt`, virtual seconds). `answering` counts the
 * answers it is still working out (node.serve), for settle().
 */
function nodeWith(t, clock, path, script) {
    let first = true;
    const node = stage1Node(t, {
        onRequest(request) {
            if (first && request.path === `/v1/interfaces/${path}`) {
                first = false;
                request.sentAt = clock.now();
                script(request, node);
                return;
            }
            node.serve(request);
        },
    });
    const serve = node.serve;
    node.answering = 0;
    node.serve = async (request) => {
        node.answering++;
        try {
            return await serve(request);
        } finally {
            node.answering--;
        }
    };
    return node;
}

/** A signing interface, started, and whether it has been up. */
async function connected(t) {
    const iface = await signingInterface();
    t.after(() => { iface.disconnect(); });
    const seen = { up: false };
    iface.once("up", () => { seen.up = true; });
    iface.start();
    return { iface, seen };
}

const NO_ANSWER = (what) => `DESIGN_PRINCIPLES §1 violation: the ${what} request to the PHP node has no answer 5 s after it was sent; its answer, or its own failure, decides it`;
const LATE = (what, status, s) => `DESIGN_PRINCIPLES §1 violation: the ${what} request to the PHP node was answered (HTTP ${status}) ${s} s after it was sent`;
const sinceT0 = (seconds) => Math.round((seconds - T0) * 1000);

/** Each request, by its path and the name its lines give it. */
const REQUESTS = [["challenge", "challenge"], ["register", "registration"], ["exchange", "exchange"], ["goodbye", "goodbye"]];

/**
 * Connect over a PHP node whose first request to `path` `script` handles;
 * for the goodbye, send one once the interface is up (the interface has no
 * beacon, so it goes as a keepalive fetch). Then let 20 s pass, so that any
 * watch still armed would have run.
 */
async function run(t, clock, path, script) {
    const node = nodeWith(t, clock, path, script);
    const { iface, seen } = await connected(t);
    assert.ok(await pass(60, { clock, node, iface }, () => seen.up), "up within 60 s");
    if (path === "goodbye") {
        assert.equal(iface.beacon, null, "(this interface has no beacon)");
        assert.equal(iface.goodbye(), true);
    }
    await pass(20, { clock, node, iface });
    const request = node.requests.find((r) => r.sentAt !== undefined);
    assert.ok(request, `a ${path} request was sent`);
    return { node, iface, request };
}

test("an answer 5 s after its send is not said; exactly 5 s is within the rule", async (t) => {
    for (const [path, what] of REQUESTS) {
        await t.test(what, async (t) => {
            const { clock, lines } = setUp(t);
            const { request } = await run(t, clock, path, (r, node) => clock.after(5, () => node.serve(r)));
            assert.equal(request.answered.status, 200);
            assert.deepEqual(lines, []);
        });
    }
});

test("no answer 5 s after its send is said once, at 5 s; the answer after it is said with its time, and still decides", async (t) => {
    for (const [path, what] of REQUESTS) {
        await t.test(what, async (t) => {
            const { clock, lines } = setUp(t);
            const { iface, request } = await run(t, clock, path, (r, node) => clock.after(6.5, () => node.serve(r)));
            assert.deepEqual(lines, [
                { at: sinceT0(request.sentAt) + 5_001, text: NO_ANSWER(what) },
                { at: sinceT0(request.sentAt) + 6_500, text: LATE(what, 200, "6.500") },
            ], "the first millisecond past 5 s, then the answer with its time");
            assert.equal(request.answered.status, 200);
            assert.equal(iface.isUp, true, "a late success decides nothing else: it is said");
        });
    }
});

test("a request that fails or is aborted before 5 s leaves no line: its own failure decided it", async (t) => {
    for (const [how, end] of [["aborted by check()", (iface) => iface.check("online")], ["failed on the network", (iface, r) => r.fail()]]) {
        await t.test(how, async (t) => {
            const { clock, lines } = setUp(t);
            let iface = null;
            const node = nodeWith(t, clock, "challenge", (r) => clock.after(3, () => end(iface, r)));
            const made = await connected(t);
            iface = made.iface;
            assert.ok(await pass(60, { clock, node, iface }, () => made.seen.up), "up");
            await pass(20, { clock, node, iface });
            assert.equal(node.count("challenge"), 2, "the challenge after it connected");
            assert.deepEqual(lines, []);
        });
    }
});

test("a request aborted, or failed, 7 s after its send was said once, at 5 s; its end adds nothing", async (t) => {
    for (const [how, end] of [["aborted by check()", (iface) => iface.check("online")], ["failed on the network", (iface, r) => r.fail()]]) {
        await t.test(how, async (t) => {
            const { clock, lines } = setUp(t);
            let iface = null;
            const node = nodeWith(t, clock, "challenge", (r) => clock.after(7, () => end(iface, r)));
            const made = await connected(t);
            iface = made.iface;
            assert.ok(await pass(60, { clock, node, iface }, () => made.seen.up), "up");
            await pass(20, { clock, node, iface });
            assert.equal(node.count("challenge"), 2, "the challenge after it connected");
            assert.deepEqual(lines, [{ at: 5_001, text: NO_ANSWER("challenge") }]);
        });
    }
});

test("a stop ends every watch: a goodbye still in flight when the PHP node supersedes the session is not said", async (t) => {
    const { clock, lines } = setUp(t);
    const node = nodeWith(t, clock, "goodbye", () => {});   // the goodbye is never answered
    const { iface, seen } = await connected(t);
    assert.ok(await pass(60, { clock, node, iface }, () => seen.up), "up");
    let stopped = null;
    iface.once("stopped", (reason) => { stopped = reason; });
    assert.equal(iface.goodbye(), true);
    const sentAt = clock.now();
    node.supersede(iface.identity.hashHex);   // the next poll's exchange is answered 409 session_superseded (§8)
    assert.ok(await pass(60, { clock, node, iface }, () => stopped !== null), "stopped");
    assert.equal(stopped, PostInterface.STOP_SUPERSEDED);
    assert.ok(clock.now() < sentAt + 5, "stopped before the goodbye's 5 s");
    await pass(20, { clock, node, iface });
    assert.deepEqual(lines, [], "no line for the goodbye");
    assert.equal(node.requests.find((r) => r.sentAt !== undefined).settled, false, "the goodbye was never answered");
});
