/**
 * RATCHETS IN THE PAGE — app.js over lib/reticulum and lib/lxmf.
 *
 *   - OwnRatchets keeps the lxmf.delivery ratchet keys, RNS's ratchet file
 *     as base64, one key per destination, as lib/lxmf's client hands them
 *     to lxmfStore ("lxmf.ratchets", lib/ratchet_store.js); a stored value
 *     that is not one is refused and left in place.
 *   - PeerRatchets keeps a peer's announced ratchet across page loads only
 *     for a peer ContactStore has a row for (made before the announce or
 *     after it), or one kept already: every announcer's stays in the
 *     endpoint's memory while the page runs (KnownDestination.ratchet), as
 *     in RNS, but localStorage, which the messages share and whose writes
 *     sSet drops silently when it is full, does not grow with every
 *     announce heard. Written only on a change; an entry older than 30 days
 *     is dropped at load; at connect each kept one goes to the endpoint with
 *     its key (_rememberLxmfKey), so it is used at once.
 *   - IdMgr removes both when the identity is forgotten or replaced.
 *   - The distro announce carries no ratchet: several devices hold the
 *     distro identity, and the phones build its announce without one.
 *
 * The propagated encrypt and decrypt, to and from ratchets, are lib/lxmf's
 * now (lxmf-tests: client.test.js and the vectors); lib/reticulum's ratchet
 * rules are Reticulum-post's js/test (vectors announces_with_ratchets,
 * encrypt_to_ratchet; behaviour §4.3); stock RNS's ratchet file is
 * switch-tests/ratchet_store.test.js's.
 *
 * Run: node --test ratchets_app.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Medium, addClient } from "./lxmf-tests/helpers.js";
import { Endpoint, Identity, VirtualClock } from "./lib/reticulum/index.js";
import { encode } from "./lib/reticulum/msgpack.js";
import { equal, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { encodePacket, PacketType, DestinationType } from "./lib/reticulum/packet.js";
import { addressHexOf, addressOf } from "./lib/hashes.js";
import { readDeliveryAppData } from "./lib/lxmf/index.js";
import { asLibraryRatchetStore, asStockRatchetFile } from "./lib/ratchet_store.js";
import * as Rfed from "./lib/rfed.js";
import { ALICE, DISTRO_APP_DATA_METHODS, app, build, compile, fn, install, keptStampOf, methodBody, stampEnv, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const hex = (b) => Buffer.from(b).toString("hex");
const quiet = { log() {}, warn() {}, error() {} };
const SECOND = 1000;
const DAY = 24 * 60 * 60;

/** localStorage, and app.js's sGet, sSet and sSetKept over it. */
function storage() {
    const data = new Map();
    let writes = 0;
    const localStorage = {
        getItem: (k) => (data.has(k) ? data.get(k) : null),
        setItem: (k, v) => { writes++; data.set(k, String(v)); },
        removeItem: (k) => { data.delete(k); },
    };
    const env = { localStorage, PFX: "retichat_" };
    return {
        ...env, data,
        writes: () => writes,
        sGet: fn("sGet", "k", env),
        sSet: fn("sSet", "k, v", env),
        sSetKept: fn("sSetKept", "k, v", env),
    };
}

/** The page's ratchet stores and IdMgr over `page`; `contacts` holds the
 *  destination hashes (hex) ContactStore has a row for; `rns` stands for
 *  RnsClient (its endpoint, for PeerRatchets.rowAdded). */
function stores(page, contacts = new Set(), rns = { _endpoint: null }) {
    const PeerRatchets = build("PeerRatchets", {
        sGet: page.sGet, sSet: page.sSet, localStorage: page.localStorage, PFX: page.PFX,
        Buffer, fromHex, RnsClient: rns, ContactStore: { known: (h) => contacts.has(h) },
    });
    PeerRatchets.init();
    const OwnRatchets = build("OwnRatchets", { localStorage: page.localStorage, PFX: page.PFX, sSetKept: page.sSetKept, Buffer });
    const IdMgr = build("IdMgr", {
        sGet: page.sGet, sSet: page.sSet, ID_KEY: "identity_private_key",
        Identity, toHex, fromHex, equal, addressHexOf, OwnRatchets, PeerRatchets,
    });
    return { PeerRatchets, OwnRatchets, IdMgr };
}

/** app.js's lxmfStore for the delivery address `ownDest`, over `page` and its OwnRatchets. */
function lxmfStore(page, OwnRatchets, ownDest) {
    return fn("lxmfStore", "ownDest", { sGet: page.sGet, sSet: page.sSet, OwnRatchets, asLibraryRatchetStore, asStockRatchetFile, toHex, fromHex })(ownDest);
}

/**
 * The page's endpoint on `medium`, hearing announces as app.js does: an
 * lxmf.delivery announce goes through the real _onDeliveryAnnounce (the
 * rest of what it does stubbed). `heard` keeps each announcer's ratchet.
 */
function pageOn(medium, PeerRatchets) {
    const side = medium.add("page");
    const heard = new Map();
    const self = install({ _decideHeldGroupChanges() {}, _markGroupPeerReady() {} },
        { PeerRatchets, ContactStore: { updateFromAnnounce() {} }, GroupStore: { heldChanges: () => [] }, Date },
        ["_onDeliveryAnnounce(hash, announce)"]);
    side.endpoint.on("announce", (announce) => {
        heard.set(toHex(announce.destinationHash), announce.ratchet);
        self._onDeliveryAnnounce(toHex(announce.destinationHash), announce);
    });
    return { ...side, heard };
}

/** connect()'s _rememberLxmfKey over PeerRatchets: a key, with the ratchet kept for it, to `endpoint`. */
const rememberer = (PeerRatchets) => compile("async _rememberLxmfKey(publicKey, endpoint = this._endpoint)", { PeerRatchets, addressHexOf, console: quiet })({});

test("PeerRatchets keeps a contact's announced ratchet, not every announcer's; every one is used while the page runs; written only on a change; a kept destination's new ratchet replaces it", async (t) => {
    let now = 1_800_000_000 * SECOND;
    t.mock.method(Date, "now", () => now);
    const page = storage();
    const contacts = new Set();
    const { PeerRatchets } = stores(page, contacts);
    const kept = () => page.sGet("ratchets_known_v1") ?? {};
    const medium = new Medium();
    const pg = pageOn(medium, PeerRatchets);
    const stranger = await addClient(medium, "stranger"), contact = await addClient(medium, "contact");
    const S = stranger.client.addressHex, C = contact.client.addressHex;
    contacts.add(C);
    await stranger.client.announce();
    await contact.client.announce();
    await medium.settle();
    const rS = pg.heard.get(S), rC = pg.heard.get(C);
    assert.ok(rS && rC, "both announced a ratchet");
    assert.deepEqual(Object.keys(kept()), [C], "the contact's is kept, the stranger's announce is not");
    assert.deepEqual(kept()[C], [hex(rC), now / SECOND], "[ratchet, received]");
    assert.equal(hex(pg.endpoint.known(stranger.client.address).currentRatchet(medium.clock.now())), hex(rS),
        "the stranger's is in the endpoint's memory, used while the page runs");

    const writes = page.writes();
    await contact.client.announce();   // not due to rotate: the same ratchet
    await medium.settle();
    assert.equal(hex(pg.heard.get(C)), hex(rC));
    assert.equal(page.writes(), writes, "nothing changed, nothing written");

    now += 60 * SECOND;
    await medium.advance(1801);       // past the 30-minute rotation
    await contact.client.announce();
    await medium.settle();
    const rC2 = pg.heard.get(C);
    assert.notEqual(hex(rC2), hex(rC), "rotated");
    assert.deepEqual(kept()[C], [hex(rC2), now / SECOND], "a kept destination's new ratchet replaces the old one");
});

test("after a reload a kept ratchet is used at once, a stranger's that was only announced is not; an entry older than 30 days is dropped at load", async (t) => {
    let now = 1_800_000_000 * SECOND;
    t.mock.method(Date, "now", () => now);
    const page = storage();
    const contacts = new Set();
    const medium = new Medium();
    const pg = pageOn(medium, stores(page, contacts).PeerRatchets);
    const contact = await addClient(medium, "contact"), stranger = await addClient(medium, "stranger");
    contacts.add(contact.client.addressHex);
    await contact.client.announce();
    await stranger.client.announce();
    await medium.settle();
    const rC = pg.heard.get(contact.client.addressHex);

    // The next page load: a new endpoint, given the keys as connect() gives them.
    const reload = () => {
        const PeerRatchets = stores(page, contacts).PeerRatchets;
        const endpoint = new Endpoint({ clock: new VirtualClock(now / SECOND), log: () => {} });
        return { PeerRatchets, endpoint, remember: (who) => rememberer(PeerRatchets)(who.identity.publicKey, endpoint) };
    };
    now += (30 * DAY - 60) * SECOND;
    let next = reload();
    await next.remember(contact);
    await next.remember(stranger);
    assert.equal(hex(next.endpoint.known(contact.client.address).currentRatchet(now / SECOND)), hex(rC), "the contact's, from storage");
    assert.equal(next.endpoint.known(stranger.client.address).currentRatchet(now / SECOND), null,
        "the stranger's was never kept: its identity key until it announces again");

    // Thirty days after it was received.
    now += 2 * 60 * SECOND;
    const writes = page.writes();
    next = reload();
    assert.deepEqual(page.sGet("ratchets_known_v1"), {}, "dropped at load");
    assert.equal(page.writes(), writes + 1, "and the key rewritten once");
    await next.remember(contact);
    assert.equal(next.endpoint.known(contact.client.address).currentRatchet(now / SECOND), null);
});

test("OwnRatchets keeps the delivery destination's keys as RNS's ratchet file in base64, read back on the next load; a stored value that is not one is refused and left in place", async () => {
    const page = storage();
    const { OwnRatchets } = stores(page);
    const me = await Identity.create();
    const own = addressHexOf(me.publicKey, "lxmf.delivery");
    const medium = new Medium();
    const first = await addClient(medium, "page", { identity: me, store: lxmfStore(page, OwnRatchets, own) });
    await first.client.announce();
    const stored = page.localStorage.getItem(`retichat_ratchets_${own}`);
    assert.ok(stored, "kept under ratchets_<address>");
    const blob = Buffer.from(JSON.parse(stored), "base64");
    const keys = first.client.delivery.ratchetKeys.map((k) => k.privateKey);
    assert.equal(keys.length, 1);
    const file = encode(new Map([["signature", await me.sign(encode(keys))], ["ratchets", encode(keys)]]));
    assert.equal(hex(blob), hex(file), "byte for byte the file RNS writes: {signature, ratchets}");
    const next = await addClient(medium, "page again", { identity: me, store: lxmfStore(page, OwnRatchets, own) });
    assert.deepEqual(next.client.delivery.ratchetKeys.map((k) => hex(k.privateKey)), keys.map(hex), "the next load reads them");

    const other = await Identity.create();
    const otherKeys = [new Uint8Array(32).fill(5)];
    const othersFile = Buffer.from(encode(new Map([["signature", await other.sign(encode(otherKeys))], ["ratchets", encode(otherKeys)]]))).toString("base64");
    for (const [why, value] of [
        ["not JSON", "{not json"],
        ["not a string", JSON.stringify({ a: 1 })],
        ["another identity's file", JSON.stringify(othersFile)],
    ]) {
        page.localStorage.setItem(`retichat_ratchets_${own}`, value);
        const refused = await addClient(medium, `refused: ${why}`, { identity: me, store: lxmfStore(page, OwnRatchets, own) });
        await refused.client.announce();
        assert.deepEqual(refused.client.delivery.ratchetKeys, [], `${why}: refused, no ratchets`);
        assert.equal(page.localStorage.getItem(`retichat_ratchets_${own}`), value, `${why}: left in place, even after an announce`);
        assert.ok(refused.log.lines.some((l) => l.level === "error" && /ratchet store/.test(l.message)), `${why}: said`);
    }
});

test("forgetting the identity, or replacing it with another, removes its stored ratchets and the kept peer ratchets; importing the same identity again does not", async () => {
    const page = storage();
    const peer = "ab".repeat(16);
    const { PeerRatchets, OwnRatchets, IdMgr } = stores(page, new Set([peer]));
    const own = (identity) => `retichat_ratchets_${addressHexOf(identity.publicKey, "lxmf.delivery")}`;
    const medium = new Medium();
    const fill = async (identity) => {
        const c = await addClient(medium, "page", { identity, store: lxmfStore(page, OwnRatchets, addressHexOf(identity.publicKey, "lxmf.delivery")) });
        await c.client.announce();
        PeerRatchets.remembered(peer, { ratchet: Buffer.alloc(32, 1), received: Date.now() / 1000 });
        assert.ok(page.localStorage.getItem(own(identity)));
        assert.ok(page.localStorage.getItem("retichat_ratchets_known_v1"));
    };

    const me = await IdMgr.create();
    await fill(me);
    await IdMgr.importHex(IdMgr.privKey);
    assert.ok(page.localStorage.getItem(own(me)), "the same identity again: its ratchets stay");
    assert.ok(PeerRatchets.load(peer));

    IdMgr.forget();
    assert.equal(page.localStorage.getItem(own(me)), null, "forgotten: its ratchets go");
    assert.equal(page.localStorage.getItem("retichat_ratchets_known_v1"), null, "and the kept peer ratchets");
    assert.equal(PeerRatchets.load(peer), null, "from memory too, so nothing writes them back");

    const second = await IdMgr.create();
    await fill(second);
    const third = await IdMgr.importHex(toHex((await Identity.create()).privateKey));
    assert.notEqual(hex(third.hash), hex(second.hash));
    assert.equal(page.localStorage.getItem(own(second)), null, "replaced by another identity: the old one's ratchets go");
    assert.equal(page.localStorage.getItem("retichat_ratchets_known_v1"), null);
});

test("the distro announce carries no ratchet: `/distro/announce [announce, false]`, nothing between the random hash and the signature, and it reads as an announce without one", async () => {
    const distro = await Identity.fromPrivateKey(fromHex(ALICE.privateKey));
    const distroHash = addressOf(distro.publicKey, "lxmf.delivery");
    const asked = [];
    const page = storage();
    page.sSet("distro_announce_stamp", keptStampOf(ALICE));
    const self = {
        _endpoint: {}, _cfg: { rfedNodeHash: "ab".repeat(16) },
        _rfedAsk: async (path, packed) => { asked.push([path, Rfed.decode(packed)]); return { ok: true }; },
    };
    install(self, {
        DistroManager: { has: true, identity: distro, hash: distro.hashHex, lxmfDeliveryHash: toHex(distroHash) },
        ...stampEnv(), Rfed, Buffer, OwnNames: { announce: null }, sGet: page.sGet, sSet: page.sSet, Date, console: quiet,
    }, ['async _publishDistroAnnounce(why = "")', ...DISTRO_APP_DATA_METHODS, "_rfedNodeInUse()"]);
    assert.equal(await self._publishDistroAnnounce("a test"), true);
    assert.equal(asked.length, 1);
    const [path, [announceData, ratchet]] = asked[0];
    assert.equal(path, "/distro/announce");
    assert.equal(ratchet, false, "no ratchet: the node sends it on with the context flag unset (RFed.md §5.2)");
    const appData = encode([null, null, [0xD0]]);
    assert.equal(announceData.length, 64 + 10 + 10 + 64 + appData.length + 18, "the last 18 bytes: its network stamp (LXMF_BEHAVIOUR.md §4.1)");

    // As the node sends it on: an announce packet, context flag unset. A
    // page's endpoint takes it as the Distro's announce, with no ratchet.
    const endpoint = new Endpoint({ log: () => {} });
    let sink = null;
    endpoint.attach({ connect: (s) => { sink = s; }, send() {} });
    const heard = [];
    endpoint.on("announce", (a) => heard.push(a));
    sink.receive(encodePacket({ packetType: PacketType.ANNOUNCE, destinationType: DestinationType.SINGLE, contextFlag: false, destination: distroHash, data: Uint8Array.from(announceData) }));
    await endpoint.idle();
    assert.equal(heard.length, 1, "validates as an announce without a ratchet");
    assert.equal(toHex(heard[0].destinationHash), toHex(distroHash));
    assert.equal(heard[0].ratchet, null);
    assert.equal(readDeliveryAppData(heard[0].appData).distro, true);
});

test("app.js: lib/lxmf's client keeps this identity's lxmf.delivery ratchets through OwnRatchets (lxmfStore); nothing else enables ratchets; the distro announce is made without one", () => {
    assert.match(methodBody("async connect()"), /new LxmfClient\(\{[\s\S]*?\bstore: lxmfStore\(ownLxmfDestinationHash\(\)\),/);
    assert.match(app, /case "lxmf\.ratchets": \{\s*const blob = OwnRatchets\.store\(ownDest\)\.load\(\);\s*return blob \? toHex\(asLibraryRatchetStore\(blob\)\) : null;/, "read back as lib/reticulum's store");
    assert.match(app, /case "lxmf\.ratchets": \{\s*if \(!OwnRatchets\.store\(ownDest\)\.save\(asStockRatchetFile\(fromHex\(value\)\)\)\)/, "kept as RNS's file");
    assert.doesNotMatch(app, /\bratchets:\s*(?!OwnRatchets)/, "no destination of the app's own is given ratchets");
    const announce = methodBody('async _publishDistroAnnounce(why = "")');
    assert.match(announce, /Rfed\.distroAnnounceData\(DistroManager\.identity, \{ appData \}\)/);
    assert.match(announce, /Rfed\.distroAnnounce\(announce, false\)/);
});

test("a peer that announced before ContactStore had a row for it (a DM's sender, a group member) has its ratchet kept once the row is made: after a reload it is used at once", async (t) => {
    let now = 1_800_000_000 * SECOND;
    t.mock.method(Date, "now", () => now);
    const page = storage();
    const rns = { _endpoint: null };
    /** The page's PeerRatchets and ContactStore over `page`, each over the other as in app.js. */
    const load = () => {
        let ContactStore = null;
        const PeerRatchets = build("PeerRatchets", {
            sGet: page.sGet, sSet: page.sSet, localStorage: page.localStorage, PFX: page.PFX,
            Buffer, fromHex, RnsClient: rns, ContactStore: { known: (h) => ContactStore.known(h) },
        });
        ContactStore = build("ContactStore", {
            sGet: page.sGet, sSet: page.sSet, Date, PeerRatchets, toHex, fromHex, readDeliveryAppData,
            migrateContact: (c) => c, contactName: () => "", shortHash: (h) => h.slice(0, 8), cleanDisplayName: (n) => n,
            acceptMessageNameAt: () => false, App: {}, RnsClient: rns,
        });
        ContactStore.init();
        PeerRatchets.init();
        return { ContactStore, PeerRatchets };
    };
    const { ContactStore } = load();
    const kept = () => page.sGet("ratchets_known_v1") ?? {};
    const medium = new Medium(new VirtualClock(now / SECOND));   // the endpoint's clock is the page's
    const pg = pageOn(medium, load().PeerRatchets);
    rns._endpoint = pg.endpoint;
    const sender = await addClient(medium, "sender"), member = await addClient(medium, "member");
    const announced = now / SECOND;
    await sender.client.announce();
    await member.client.announce();
    await medium.settle();
    const [rSender, rMember] = [pg.heard.get(sender.client.addressHex), pg.heard.get(member.client.addressHex)];
    assert.deepEqual(kept(), {}, "strangers when they announced: in memory only");

    now += 60 * SECOND;
    ContactStore.keep(sender.client.addressHex);   // its DM arrived: a hidden row
    ContactStore.allowHeldGroupMembers([{ groupStatus: "active", members: new Map([[member.client.addressHex, {}]]) }]);
    assert.deepEqual(kept(), { [sender.client.addressHex]: [hex(rSender), announced], [member.client.addressHex]: [hex(rMember), announced] },
        "kept once each has a row, with the time it was announced");

    // The next page load.
    const reloaded = load();
    const endpoint = new Endpoint({ clock: new VirtualClock(now / SECOND), log: () => {} });
    for (const who of [sender, member]) await rememberer(reloaded.PeerRatchets)(who.identity.publicKey, endpoint);
    assert.equal(hex(endpoint.known(sender.client.address).currentRatchet(now / SECOND)), hex(rSender), "used at once, before it announces again");
    assert.equal(hex(endpoint.known(member.client.address).currentRatchet(now / SECOND)), hex(rMember));
});

test("at load the page reads the kept ratchets (the top-level PeerRatchets block, run as the page runs it), and connect() hands each to the endpoint with its key", async (t) => {
    const now = 1_800_000_000 * SECOND;
    t.mock.method(Date, "now", () => now);
    const page = storage();
    const contact = await Identity.create();
    const C = addressHexOf(contact.publicKey, "lxmf.delivery");
    const ratchet = new Uint8Array(32).fill(9);
    page.sSet("ratchets_known_v1", { [C]: [hex(ratchet), now / SECOND - 60] });
    const first = "\nconst PeerRatchets = {", last = "\nPeerRatchets.init();\n";
    const start = app.indexOf(first), end = app.indexOf(last, start);
    assert.ok(start !== -1 && end !== -1, "the block is in app.js");
    const env = { sGet: page.sGet, sSet: page.sSet, localStorage: page.localStorage, PFX: page.PFX, Buffer, fromHex, RnsClient: {}, ContactStore: { known: () => false } };
    const PeerRatchets = new Function(...Object.keys(env), `${app.slice(start, end + last.length)}\nreturn PeerRatchets;`)(...Object.values(env));
    assert.equal(hex(PeerRatchets.load(C).ratchet), hex(ratchet), "the kept ratchet, read at load");
    const endpoint = new Endpoint({ clock: new VirtualClock(now / SECOND), log: () => {} });
    await rememberer(PeerRatchets)(contact.publicKey, endpoint);
    assert.equal(hex(endpoint.known(fromHex(C)).currentRatchet(now / SECOND)), hex(ratchet), "used at once");
    assert.match(methodBody("async connect()"), /await this\._rememberLxmfKeys\(\);[\s\S]*new LxmfClient\(/, "connect() remembers the keys before the client is made");
});

test("the key backup says what it does not bring back: what senders sealed to this browser's ratchets before a restore elsewhere (James, 2026-10-17)", () => {
    const body = methodBody("_buildDeviceIdentitySection()");
    const shown = body.slice(body.indexOf("if (this.state.revealDeviceKey) {"));
    assert.match(shown, /"A restored key opens new messages\. Messages sent to you before you restore it may not open\."/);
    assert.ok(shown.indexOf("A restored key") < shown.indexOf("\"secret-value\""), "with the warning, above the key itself");
});
