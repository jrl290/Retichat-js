/**
 * This device's network stamp (RnsClient._stampOwnDestination): the stamp
 * Reticulum 1.6.2 nodes require of an announce (Reticulum-post
 * RETICULUM_BEHAVIOUR.md §13.2), made once in the background on the
 * session's thread and kept with the identity. Its announces carry it while
 * SEND_ANNOUNCE_STAMP is on.
 *
 * The destination here is a stand-in with the real bytes of Bob's
 * lxmf.delivery from Reticulum-post's js/vectors/stamp_vectors.json: its
 * hash, the 90 bytes of material, and a stamp worth 25 over them, which the
 * library's own isWorth judges. The search is a stand-in too: the library's
 * own tests run real searches.
 *
 * Last, what a disconnect() leaves of the path requests that still wait for
 * their stamps (§13.4).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { Endpoint, isWorth, ANNOUNCE_STAMP_COST, ReticulumError } from "./lib/reticulum/index.js";
import { constValue, install, methodBody, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const BOB = {
    hash: "cf8a829939a16f3238324b100cf556e9",
    material: "cf8a829939a16f3238324b100cf556e9486b43c4f826cae45002a1c7f810831b81723b7494f652073f327e399c95b4150fe5145158afc16ae13d36c2c2e5ff802efedbedab239a46c129dfd0ce3065266ec60bc318e2c0f0d908",
    stamp: "430c458d7e9a0000000000271e09",
};

/** A client with Bob's destination, storage, a search it controls, and SEND_ANNOUNCE_STAMP as `send`. */
function client({ send = false, kept = null } = {}) {
    const store = new Map();
    if (kept) store.set("announce_stamp", kept);
    const dest = {
        hash: fromHex(BOB.hash),
        stampMaterial: fromHex(BOB.material),
        stamp: null,
        used: [],
        useStamp(stamp) { this.used.push(toHex(stamp)); this.stamp = stamp; },
    };
    const searches = [];
    const searchAnnounceStamp = (material, { signal, random }) => new Promise((resolve, reject) => {
        const search = { material: toHex(material), random, finish: () => resolve({ stamp: fromHex(BOB.stamp), tries: 1234 }) };
        signal.addEventListener("abort", () => reject(new ReticulumError("cancelled", "the stamp search was cancelled")));
        searches.push(search);
    });
    const warnings = [];
    let announced = 0;
    const random = (n) => new Uint8Array(n);
    const self = {
        _lxmf: { delivery: dest },
        _endpoint: { random },
        _stampSearch: null,
        _announce() { announced++; self._stampOwnDestination(); },
    };
    install(self, {
        sGet: (k) => store.get(k) ?? null,
        sSet: (k, v) => store.set(k, v),
        toHex, fromHex, isWorth, ANNOUNCE_STAMP_COST, searchAnnounceStamp,
        SEND_ANNOUNCE_STAMP: send,
        console: { log() {}, warn: (line) => warnings.push(line) },
    }, ["_keptAnnounceStamp(dest)", "async _stampOwnDestination()"]);
    return { self, dest, store, searches, warnings, random, get announced() { return announced; } };
}

test("the vector's stamp is worth 25 over Bob's material, as the library judges it", () => {
    assert.ok(isWorth(fromHex(BOB.material), fromHex(BOB.stamp), ANNOUNCE_STAMP_COST));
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

test("announces carry the stamp; _announce() sees to the stamp and the name first; a disconnect stops the search", () => {
    assert.equal(constValue("SEND_ANNOUNCE_STAMP"), true, "nodes of Reticulum 1.6.2 drop an announce without a stamp");
    assert.match(methodBody("_announce(force = false)"), /this\._stampOwnDestination\(\);\n(\s*\/\/.*\n)*\s*this\._lxmf\.displayName = OwnNames\.announce;\n\s*const announced = force \? this\._lxmf\.announce\(\) : this\._lxmf\.announceIfDue\(iface\);/);
    assert.match(methodBody("disconnect()"), /this\._stampSearch\?\.abort\(\);\n\s*this\._stampSearch = null;/);
});

test("a path request that waits for its stamp when disconnect() stops the endpoint is neither sent nor called failed; one the exchange refuses is called so", async () => {
    const endpoint = new Endpoint({ log() {} });
    const sent = [];
    let down = false;
    endpoint.attach({ connect() {}, send(raw) { if (down) throw new Error("down"); sent.push(raw); } });
    const warnings = [];
    const self = install({ _endpoint: endpoint }, { fromHex, console: { warn: (line) => warnings.push(line) } }, ["_requestPath(hex, what = hex.slice(0, 12))"]);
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
