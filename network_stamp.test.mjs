/**
 * The network stamps (RnsClient._stampOwnDestination, _stampDistro): the
 * stamp Reticulum 1.6.2 nodes require of an announce (Reticulum-post
 * RETICULUM_BEHAVIOUR.md §13.2), made once for this device's address and
 * once for its Distro's, in the background on the session's thread, and
 * kept. This device's announces carry theirs while SEND_ANNOUNCE_STAMP is
 * on. What becomes of the Distro's announces is distro_first.test.mjs's.
 *
 * The device is Bob and the Distro Alice (test_app_source.mjs), with the
 * real bytes of their addresses, the 90 bytes of material and a stamp worth
 * 25 over them, which the library's own isWorth judges. The search is a
 * stand-in: the library's own tests run real searches.
 *
 * Last, what a disconnect() leaves of the path requests that still wait for
 * their stamps (§13.4).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { Endpoint, isWorth, ANNOUNCE_STAMP_COST, ReticulumError } from "./lib/reticulum/index.js";
import * as Rfed from "./lib/rfed.js";
import { ALICE, BOB, app, constValue, install, keptStampOf, methodBody, stampEnv, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

/** A Distro Address with no known stamp. */
const CAROL = { hash: "ca".repeat(16), material: `${"ca".repeat(16)}${"5c".repeat(64)}6ec60bc318e2c0f0d908`, stamp: "11".repeat(14) };

/** A client with Bob's destination and the Distro `distro`, storage, a search it controls, and SEND_ANNOUNCE_STAMP as `send`. */
function client({ send = false, kept = null, distro = null, distroKept = null } = {}) {
    const store = new Map();
    if (kept) store.set("announce_stamp", kept);
    if (distroKept) store.set("distro_announce_stamp", distroKept);
    const dest = {
        hash: fromHex(BOB.hash),
        stampMaterial: fromHex(BOB.material),
        stamp: null,
        used: [],
        useStamp(stamp) { this.used.push(toHex(stamp)); this.stamp = stamp; },
    };
    const DistroManager = { loadError: null };
    /** The Distro on this device is now `who`, or none. */
    const hold = (who) => Object.assign(DistroManager, {
        has: Boolean(who), lxmfDeliveryHash: who?.hash ?? null,
        identity: who ? { publicKey: fromHex(who.material).slice(16, 80) } : null,
    });
    hold(distro);
    const searches = [];
    const searchAnnounceStamp = (material, { signal, random }) => new Promise((resolve, reject) => {
        const search = { material: toHex(material), random, aborted: false, finish: (who = BOB) => resolve({ stamp: fromHex(who.stamp), tries: 1234 }) };
        signal.addEventListener("abort", () => { search.aborted = true; reject(new ReticulumError("cancelled", "the stamp search was cancelled")); });
        searches.push(search);
    });
    const warnings = [];
    const published = [];
    let announced = 0;
    const random = (n) => new Uint8Array(n);
    const self = {
        _lxmf: { delivery: dest },
        _endpoint: { random },
        _stampSearch: null,
        _distroAnnounceWaits: null,
        _announce() { announced++; self._stampOwnDestination(); self._stampDistro(); },
        _rfedCarrier: () => null,
        _publishDistroAnnounce: async (why) => { published.push(why); },
    };
    install(self, {
        ...stampEnv(), Rfed, DistroManager,
        sGet: (k) => store.get(k) ?? null,
        sSet: (k, v) => store.set(k, v),
        searchAnnounceStamp,
        SEND_ANNOUNCE_STAMP: send,
        console: { log() {}, warn: (line) => warnings.push(line) },
    }, ["_keptStamp(key, dest)", "async _searchStamp(key, dest, whose)", "async _stampOwnDestination()", "_distroToStamp()", "async _stampDistro()", "_onDistroChangedForStamp()"]);
    /** Every promise chain started has run. */
    const settled = () => new Promise((resolve) => setImmediate(resolve));
    return { self, dest, store, searches, warnings, random, published, hold, settled, DistroManager, get announced() { return announced; } };
}

test("each vector's stamp is worth 25 over its material, as the library judges it", () => {
    for (const who of [BOB, ALICE]) assert.ok(isWorth(fromHex(who.material), fromHex(who.stamp), ANNOUNCE_STAMP_COST));
});

test("with none kept, the stamp is made in the background over the destination's material, counted for the bar, and kept; while sending is off, nothing uses or announces it", async () => {
    const c = client();
    const making = c.self._stampOwnDestination();
    assert.equal(c.searches.length, 1);
    assert.equal(c.searches[0].material, BOB.material);
    assert.equal(c.searches[0].random, c.random, "with the endpoint's random bytes");
    assert.deepEqual([...c.self._busy.keys()], ["stamp"], "the loading bar says so");
    c.searches[0].finish();
    await making;
    assert.deepEqual(c.store.get("announce_stamp"), { destination: BOB.hash, stamp: BOB.stamp });
    assert.equal(c.dest.stamp, null, "not used while sending is off");
    assert.equal(c.announced, 0);
    assert.equal(c.self._busy.size, 0);
    assert.equal(c.self._stampSearch, null);
});

test("one search at a time", async () => {
    const c = client();
    const making = c.self._stampOwnDestination();
    await c.self._stampOwnDestination();
    assert.equal(c.searches.length, 1);
    c.searches[0].finish();
    await making;
});

test("a stamp kept for this destination is not searched for again; while sending is off it stays unused", async () => {
    const c = client({ kept: { destination: BOB.hash, stamp: BOB.stamp } });
    await c.self._stampOwnDestination();
    assert.equal(c.searches.length, 0);
    assert.deepEqual(c.dest.used, []);
});

test("while sending is on, a kept stamp is used before the announce that asked for it", async () => {
    const c = client({ send: true, kept: { destination: BOB.hash, stamp: BOB.stamp } });
    const seeing = c.self._stampOwnDestination();
    assert.deepEqual(c.dest.used, [BOB.stamp], "before the call returns, so the announce after it carries the stamp");
    await seeing;
    assert.equal(c.searches.length, 0);
    await c.self._stampOwnDestination();
    assert.deepEqual(c.dest.used, [BOB.stamp], "once");
    assert.equal(c.announced, 0, "the announce that called it goes on to send it");
});

test("while sending is on, a stamp just made is used and announced at once", async () => {
    const c = client({ send: true });
    const making = c.self._stampOwnDestination();
    c.searches[0].finish();
    await making;
    assert.deepEqual(c.dest.used, [BOB.stamp]);
    assert.equal(c.announced, 1);
});

test("a stamp kept for another identity, or one not worth 25, is made anew", async () => {
    for (const kept of [{ destination: "00".repeat(16), stamp: BOB.stamp }, { destination: BOB.hash, stamp: "00".repeat(14) }, { destination: BOB.hash, stamp: "zz" }]) {
        const c = client({ kept });
        const making = c.self._stampOwnDestination();
        assert.equal(c.searches.length, 1, JSON.stringify(kept));
        c.searches[0].finish();
        await making;
        assert.deepEqual(c.store.get("announce_stamp"), { destination: BOB.hash, stamp: BOB.stamp });
    }
});

test("a disconnect stops the search: nothing is kept, the bar's count ends, nothing is said, and the next announce starts it again", async () => {
    const c = client();
    const making = c.self._stampOwnDestination();
    c.self._stampSearch.abort(); // as disconnect() does
    await making;
    assert.equal(c.store.has("announce_stamp"), false);
    assert.equal(c.self._busy.size, 0);
    assert.deepEqual(c.warnings, []);
    assert.equal(c.self._stampSearch, null);
    const again = c.self._stampOwnDestination();
    assert.equal(c.searches.length, 2);
    c.searches[1].finish();
    await again;
    assert.deepEqual(c.store.get("announce_stamp"), { destination: BOB.hash, stamp: BOB.stamp });
});

// ── The Distro's stamp (LXMF_BEHAVIOUR.md §4.1) ─────────────────────────────

test("the Distro's stamp is searched for once this device's own is made, over the Distro's address and key, counted for the bar, and kept beside it", async () => {
    const c = client({ send: true, distro: ALICE });
    c.self._announce();
    c.self._announce();
    assert.deepEqual(c.searches.map((s) => s.material), [BOB.material], "this device's own first");
    c.searches[0].finish(BOB);
    await c.settled();
    assert.deepEqual(c.searches.map((s) => s.material), [BOB.material, ALICE.material]);
    assert.deepEqual([...c.self._busy.keys()], ["stamp"]);
    c.self._announce();
    assert.equal(c.searches.length, 2, "one search at a time");
    c.searches[1].finish(ALICE);
    await c.settled();
    assert.deepEqual(c.store.get("distro_announce_stamp"), keptStampOf(ALICE));
    assert.deepEqual(c.store.get("announce_stamp"), keptStampOf(BOB));
    assert.deepEqual(c.dest.used, [BOB.stamp]);
    assert.equal(c.self._busy.size, 0);
    c.self._announce();
    assert.equal(c.searches.length, 2, "both kept");
    assert.deepEqual(c.published, [], "no announce waited for it");
});

test("no Distro, no search for its stamp; one kept for this Distro is not searched for again, one kept for another or not worth 25 is", async () => {
    const none = client({ send: true, kept: keptStampOf(BOB) });
    none.self._announce();
    assert.equal(none.searches.length, 0);
    const held = client({ send: true, kept: keptStampOf(BOB), distro: ALICE, distroKept: keptStampOf(ALICE) });
    held.self._announce();
    assert.equal(held.searches.length, 0);
    for (const distroKept of [keptStampOf(BOB), { destination: ALICE.hash, stamp: BOB.stamp }]) {
        const c = client({ send: true, kept: keptStampOf(BOB), distro: ALICE, distroKept });
        c.self._announce();
        assert.deepEqual(c.searches.map((s) => s.material), [ALICE.material], JSON.stringify(distroKept));
    }
});

test("a Distro made before the first announce of a connection: its search goes at once when this device's own stamp is kept, which is used though that search runs, and after this device's own otherwise", async () => {
    const c = client({ send: true, kept: keptStampOf(BOB) });
    c.hold(ALICE);
    c.self._onDistroChangedForStamp();
    assert.deepEqual(c.searches.map((s) => s.material), [ALICE.material]);
    c.self._announce();
    assert.deepEqual(c.dest.used, [BOB.stamp]);
    assert.equal(c.searches.length, 1);

    const none = client({ send: true });
    none.hold(ALICE);
    none.self._onDistroChangedForStamp();
    assert.equal(none.searches.length, 0);
    none.self._announce();
    assert.deepEqual(none.searches.map((s) => s.material), [BOB.material]);
});

test("another Distro gets a stamp of its own, and a Distro forgotten takes its stamp with it: the one kept goes, and the search for it ends", async () => {
    const c = client({ kept: keptStampOf(BOB), distro: ALICE, distroKept: keptStampOf(ALICE) });
    c.self._onDistroChangedForStamp();
    assert.deepEqual(c.store.get("distro_announce_stamp"), keptStampOf(ALICE), "the same Distro: its stamp stays");
    assert.equal(c.searches.length, 0);

    c.hold(CAROL);
    c.self._distroAnnounceWaits = { link: {}, why: "an announce of Alice's" };
    c.self._onDistroChangedForStamp();
    assert.equal(c.store.get("distro_announce_stamp"), null);
    assert.equal(c.self._distroAnnounceWaits, null);
    assert.deepEqual(c.searches.map((s) => s.material), [CAROL.material]);

    c.hold(ALICE);
    c.self._onDistroChangedForStamp();
    assert.equal(c.searches[0].aborted, true);
    assert.deepEqual(c.searches.map((s) => s.material), [CAROL.material, ALICE.material], "the next one's at once");
    await c.settled();
    c.self._announce();
    assert.equal(c.searches.length, 2, "still one at a time, once the first has ended");
    assert.equal(c.self._busy.size, 1);
    c.searches[1].finish(ALICE);
    await c.settled();
    assert.deepEqual(c.store.get("distro_announce_stamp"), keptStampOf(ALICE));

    c.hold(null);
    c.self._onDistroChangedForStamp();
    assert.equal(c.store.get("distro_announce_stamp"), null);
    c.hold(CAROL);
    c.self._onDistroChangedForStamp();
    c.hold(null);
    c.self._onDistroChangedForStamp();
    assert.equal(c.searches[2].aborted, true);
    await c.settled();
    assert.equal(c.searches.length, 3, "none without a Distro");
    assert.equal(c.store.get("distro_announce_stamp"), null);
    assert.deepEqual(c.warnings, []);
});

test("a Distro key that does not open takes no stamp away, and a change of the Distro leaves this device's own search alone", async () => {
    const c = client({ distroKept: keptStampOf(ALICE) });
    c.DistroManager.loadError = "the key does not open";
    c.self._onDistroChangedForStamp();
    assert.deepEqual(c.store.get("distro_announce_stamp"), keptStampOf(ALICE));

    const own = client({ send: true });
    own.self._announce();
    own.hold(ALICE);
    own.self._onDistroChangedForStamp();
    assert.deepEqual(own.searches.map((s) => [s.material, s.aborted]), [[BOB.material, false]]);
    own.searches[0].finish(BOB);
    await own.settled();
    assert.deepEqual(own.searches.map((s) => s.material), [BOB.material, ALICE.material]);
});

test("an announce of the Distro that waited is handed in when the stamp is made, on the link it was due on; not on another link, nor once the search was stopped", async () => {
    const link = {}, another = {};
    for (const [up, handedIn] of [[link, ["the node holds none"]], [another, []], [null, []]]) {
        const c = client({ kept: keptStampOf(BOB), distro: ALICE });
        c.self._announce();
        c.self._distroAnnounceWaits = { link, why: "the node holds none" };
        c.self._rfedCarrier = () => up;
        c.searches[0].finish(ALICE);
        await c.settled();
        assert.deepEqual(c.published, handedIn);
    }
    const none = client({ kept: keptStampOf(BOB), distro: ALICE });
    none.self._announce();
    none.self._distroAnnounceWaits = { link: null, why: "due with no link up" };
    none.searches[0].finish(ALICE);
    await none.settled();
    assert.deepEqual(none.published, []);
    const stopped = client({ kept: keptStampOf(BOB), distro: ALICE });
    stopped.self._announce();
    stopped.self._distroAnnounceWaits = { link, why: "the node holds none" };
    stopped.self._rfedCarrier = () => link;
    stopped.self._stampSearch.abort();
    await stopped.settled();
    assert.deepEqual(stopped.published, []);
    assert.equal(stopped.store.has("distro_announce_stamp"), false);
});

test("announces carry the stamp; _announce() sees to the stamps and the name first; a disconnect stops the search, and an announce that waits for it; the Distro changing sees to its stamp", () => {
    assert.equal(constValue("SEND_ANNOUNCE_STAMP"), true, "nodes of Reticulum 1.6.2 drop an announce without a stamp");
    assert.match(methodBody("_announce(force = false)"), /this\._stampOwnDestination\(\);\n\s*this\._stampDistro\(\);\n(\s*\/\/.*\n)*\s*this\._lxmf\.displayName = OwnNames\.announce;\n\s*const announced = force \? this\._lxmf\.announce\(\) : this\._lxmf\.announceIfDue\(iface\);/);
    assert.match(methodBody("disconnect()"), /this\._stampSearch\?\.abort\(\);\n\s*this\._stampSearch = null;\n\s*this\._distroAnnounceWaits = null;/);
    assert.match(app, /\nDistroManager\.onChange\(\(\) => RnsClient\._onDistroChangedForStamp\(\)\);\n/);
});

test("a path request that waits for its stamp when disconnect() stops the endpoint is neither sent nor called failed; one the exchange refuses is called so", async () => {
    const endpoint = new Endpoint({ log() {} });
    const sent = [];
    let down = false;
    endpoint.attach({ connect() {}, send(raw) { if (down) throw new Error("down"); sent.push(raw); } });
    const warnings = [];
    const self = install({ _endpoint: endpoint, _pathAskedAt: new Map() }, { fromHex, console: { warn: (line) => warnings.push(line) } }, ["_requestPath(hex, what = hex.slice(0, 12))"]);
    const ask = async (hex, then = () => {}) => {
        self._requestPath(hex);
        then();
        await endpoint.idle();
        await new Promise((resolve) => setImmediate(resolve));
    };
    await ask("11".repeat(16));
    assert.equal(sent.length, 1);
    down = true;
    await ask("22".repeat(16));
    assert.deepEqual(warnings, ["[retichat] Path request for 222222222222 failed: the interface refused the packet: down"]);
    down = false;
    await ask("33".repeat(16), () => endpoint.stop());
    assert.equal(sent.length, 1);
    assert.equal(warnings.length, 1);
    assert.match(methodBody("disconnect()"), /this\._endpoint\?\.stop\(\);/);
});
