/**
 * When the page announces (LXMF_BEHAVIOUR.md §4.1): app.js's _announce(),
 * at a registration, an announce interval and a stamp just made, over
 * lib/lxmf's client on a real endpoint and app.js's storage. Each reason an
 * announce is due, and the limit, are lxmf-tests/announce_record.test.js's.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { ANNOUNCE_STAMP_COST, Identity, isWorth } from "./lib/reticulum/index.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { PacketType, decodePacket } from "./lib/reticulum/packet.js";
import { Medium, addClient } from "./lxmf-tests/helpers.js";
import { app, constValue, fn, install, memoryStorage, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

// Bob, whose lxmf.delivery has a known network stamp: announce_stamp in
// Reticulum-post's js/vectors/stamp_vectors.json.
const BOB = {
    privateKey: "c8d3753ff875808a925eeeaa3102449191da02ef1968fb34a4272a8196b39c508f8c61ebb4678bc5a7dafce180ab1294c881c4890de2fa2f6879ecba2228ba18",
    hash: "cf8a829939a16f3238324b100cf556e9",
    stamp: "430c458d7e9a0000000000271e09",
};
const KEPT_STAMP = { destination: BOB.hash, stamp: BOB.stamp };
const quiet = { log() {}, warn() {}, error() {} };

/** Bob's page as it loads over `storage`: app.js's methods over its client, and an exchange the PHP node gives `interfaceId`. */
async function load(medium, storage, interfaceId = "one") {
    const OwnRatchets = { store: () => ({ load: () => null, save: () => true }) };
    const store = fn("lxmfStore", "ownDest", { sGet: storage.sGet, sSet: storage.sSet, OwnRatchets, asStockRatchetFile: (bytes) => bytes, toHex, fromHex })(BOB.hash);
    const bob = await addClient(medium, "bob", { store, identity: await Identity.fromPrivateKey(fromHex(BOB.privateKey)) });
    const iface = Object.assign(bob.endpoint.interface, { interfaceId, isRegistered: true, isDown: false });
    const names = { announce: null };
    const searches = []; // each ends when called
    const self = { _lxmf: bob.client, _endpoint: bob.endpoint, _iface: iface, _stampSearch: null, _onTick: [], _cfg: {}, _initialized: true, _requestPropagationPath() {} };
    install(self, {
        sGet: storage.sGet, sSet: storage.sSet, toHex, fromHex, isWorth, ANNOUNCE_STAMP_COST, OwnNames: names, console: quiet,
        SEND_ANNOUNCE_STAMP: constValue("SEND_ANNOUNCE_STAMP"),
        searchAnnounceStamp: () => new Promise((resolve) => searches.push(() => resolve({ stamp: fromHex(BOB.stamp), tries: 1 }))),
    }, ["_onExchangeRegistered()", "_tick()", "_announce(force = false)", "_keptAnnounceStamp(dest)", "async _stampOwnDestination()"]);
    /** Runs `what`, then gives the announces it sent, as hex. */
    const sentBy = async (what) => {
        const before = bob.sent.length;
        what();
        await medium.settle();
        return bob.sent.slice(before).filter((raw) => decodePacket(raw).packetType === PacketType.ANNOUNCE).map(toHex);
    };
    return {
        names, searches, iface,
        register: () => sentBy(() => self._onExchangeRegistered()),
        tick: () => sentBy(() => self._tick()),
        announce: () => sentBy(() => self._announce(true)),
        find: () => sentBy(() => searches.shift()()),
    };
}

test("a page loaded again on the same interface id announces nothing more until 65 minutes after the last announce; one given a new id announces", async () => {
    const medium = new Medium();
    const storage = memoryStorage();
    storage.sSet("announce_stamp", KEPT_STAMP);
    const first = await load(medium, storage);
    const [announce] = await first.register();
    assert.ok(announce.includes(BOB.stamp), "with the kept stamp");
    const record = storage.sGet("announce_record");
    assert.deepEqual([record.destination, record.interfaceId, record.appData, record.stamped, record.inRow], [BOB.hash, "one", "93c0c090", true, 1]);
    await medium.advance(300);
    assert.equal((await first.tick()).length, 0);

    const again = await load(medium, storage);
    assert.equal((await again.register()).length, 0);
    await medium.advance(3300);
    assert.equal((await again.tick()).length, 0);
    await medium.advance(300);
    assert.equal((await again.tick()).length, 1, "65 minutes after the last");

    const moved = await load(medium, storage, "two");
    assert.equal((await moved.register()).length, 1);
    assert.equal(storage.sGet("announce_record").inRow, 2, "the count goes on through the reload");
});

test("with no stamp kept, its search starts though no announce is due, and the stamp found is announced at once", async () => {
    const medium = new Medium();
    const storage = memoryStorage();
    const [bare] = await (await load(medium, storage)).register();
    assert.ok(bare && !bare.includes(BOB.stamp), "until it is made, an announce goes without one");

    const again = await load(medium, storage);
    assert.equal((await again.register()).length, 0);
    assert.equal(again.searches.length, 1);
    const [stamped] = await again.find();
    assert.ok(stamped.includes(BOB.stamp));
    assert.deepEqual(storage.sGet("announce_stamp"), KEPT_STAMP);
    assert.equal((await again.tick()).length, 0);
});

test("a new Announce Display Name goes out at the next announce interval", async () => {
    const medium = new Medium();
    const page = await load(medium, memoryStorage());
    await page.register();
    page.names.announce = "Bob";
    const [announce] = await page.tick();
    assert.ok(announce.endsWith("93c403426f62c090"), "[bin \"Bob\", nil, []]");
});

test("nothing goes out while the exchange is down, and the next interval after it looks again", async () => {
    const medium = new Medium();
    const page = await load(medium, memoryStorage());
    page.iface.isDown = true;
    assert.equal((await page.register()).length, 0);
    page.iface.isDown = false;
    assert.equal((await page.tick()).length, 1);
});

test("the harness's announce() goes out though none is due, and counts", async () => {
    const medium = new Medium();
    const storage = memoryStorage();
    storage.sSet("announce_stamp", KEPT_STAMP);
    const page = await load(medium, storage);
    await page.register();
    assert.equal((await page.announce()).length, 1);
    assert.equal(storage.sGet("announce_record").inRow, 2);
    assert.match(app, /\n    announce\(\) \{ RnsClient\._announce\(true\); return true; \},/);
});
