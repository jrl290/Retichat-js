/**
 * The client tells the node when its page goes away.
 *
 * Until 2026-09-22 nothing left the browser on close; the node only learned
 * an interface was gone from silence (interface_stale_after_seconds, 300 s on
 * retichat.com), and a closed tab kept capturing direct delivery for its
 * destinations that whole time. goodbye() posts /v1/interfaces/goodbye as a
 * text/plain beacon (no CORS preflight, survives unload); start() hooks it
 * to pagehide; disconnect() sends it too, after its last send. The stale
 * sweep stays as backstop.
 *
 * lib/post's PostInterface (its `beacon`, `page`, `goodbye()` and
 * `disconnect()`) over the scripted PHP node of test_stage1_node.mjs.
 * Reticulum-post's js/test/post.test.js has none of it.
 *
 * Run: node --test goodbye_beacon.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Identity } from "./lib/reticulum/index.js";
import { captureLog, eventually, fakePage, fakeTimers, rawPacket, signingInterface, stage1Node, upSigned } from "./test_stage1_node.mjs";
import { failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const URL_BASE = "https://node.example/reticulum";

/** A beacon that keeps what it was given: [{ url, blob, at }], `at` the number of requests the node had seen by then. */
function beaconOf(node) {
    const sent = [];
    const beacon = (url, blob) => { sent.push({ url, blob, at: node.requests.length }); return true; };
    return { sent, beacon };
}

test("goodbye sends the interface credentials as a text/plain beacon", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { sent, beacon } = beaconOf(node);
    const { iface } = await upSigned(t, node, clock, { beacon });
    assert.equal(iface.goodbye(), true);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].url, `${URL_BASE}/v1/interfaces/goodbye`);
    assert.equal(sent[0].blob.type, "text/plain", "text/plain needs no CORS preflight during unload");
    assert.deepEqual(JSON.parse(await sent[0].blob.text()), { interface_id: iface.interfaceId, session_token: iface.sessionToken });
    assert.equal(node.count("goodbye"), 0, "the beacon, and no fetch beside it");
});

test("goodbye is a no-op before registration and falls back to a keepalive fetch, which is watched from its send and whose answer ends the watch", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const unregistered = await signingInterface(await Identity.create());
    assert.equal(unregistered.goodbye(), false);
    assert.equal(node.requests.length, 0, "nothing asked before registering");

    const { iface } = await upSigned(t, node, clock);
    assert.equal(iface.beacon, null, "(no beacon: the fallback)");
    assert.equal(iface.goodbye(), true);
    const goodbye = await node.pending("goodbye");
    assert.equal(goodbye.keepalive, true, "the fallback must outlive the page");
    assert.deepEqual(goodbye.body, { interface_id: iface.interfaceId, session_token: iface.sessionToken });
    assert.equal(clock.watches().length, 1, "watched from its send");
    // DESIGN_PRINCIPLES §1, REGISTRATION-STAGE1.md §6: a beacon has no answer
    // to time; the keepalive fetch has, and is watched and timed like every
    // other request (post_interface_answer_rule.test.mjs).
    assert.equal((await node.serve(goodbye)).status, 200);
    await eventually(() => clock.watches().length === 0, "its answer ends the watch");

    // A goodbye that fails on the network: its own failure ends the watch.
    assert.equal(iface.goodbye(), true);
    const failing = await node.pending("goodbye");
    assert.equal(clock.watches().length, 1);
    failing.fail();
    await eventually(() => clock.watches().length === 0, "its failure ends the watch");
});

test("start hooks goodbye to pagehide once, a back/forward-cache pagehide sends none, and disconnect sends it after its last send", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const page = fakePage(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const { sent, beacon } = beaconOf(node);
    const { iface, hash } = await upSigned(t, node, clock, { beacon });

    page.pagehide(true);   // into the back/forward cache: the page may come back
    assert.equal(sent.length, 0, "a persisted pagehide sends no goodbye");
    page.pagehide(false);
    assert.equal(sent.length, 1, "pagehide sends it");

    // Hooked once, not per registration: after the node forgets the session
    // (a 401) the interface registers again, and one pagehide is one goodbye.
    node.forget(hash);
    clock.fire(clock.armed());
    await node.serveNext("exchange");   // 401: registers again at once
    await node.serveNext("exchange");
    await eventually(() => iface.isUp && node.count("register") === 2, "up again");
    page.pagehide(false);
    assert.equal(sent.length, 2, "one goodbye for one pagehide");

    // disconnect() sends what is queued first, then the goodbye (2026-11-25:
    // an exchange that lands after the goodbye marks the interface online again).
    const packet = await rawPacket(0x5a);
    iface.send(packet.raw, packet.hash);
    const carrying = await node.pending("exchange");
    // disconnect() decides within itself: the goodbye waits for the exchange in flight.
    const last = iface.disconnect();
    assert.equal(sent.length, 2, "no goodbye while the last exchange is in flight");
    assert.equal(carrying.body.packets.length, 1);
    await node.serve(carrying);
    await last;
    assert.equal(sent.length, 3, "the goodbye, after the last send");
    assert.equal(sent[2].at, node.requests.length, "nothing asked of the node after it");
    page.pagehide(false);
    assert.equal(sent.length, 3, "and the page is no longer hooked");
});
