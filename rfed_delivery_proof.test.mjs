// RFed version 3: the device has no rfed.delivery inbox (RFed.md §2, §3.4).
//
// Until RFed version 3 the web registered an inbound rfed.delivery
// destination, proved every packet on it (2026-09-26: RFed counted a packet
// delivered only when it was proved, SPEC §7) and announced it beside
// lxmf.delivery, so the node had a path back for its live fanout. This file
// pinned that handler. In version 3 the node has one RFed address,
// rfed.link (§2), and everything the device gets from it comes as a request
// on the device's own link there, `/channel/delivery` and `/lxmf/delivery`,
// whose answer `[true]` is the proof of delivery (§3.4, _onRfedLinkPush;
// rfed_link_push_contract.test.mjs). Nothing is to be registered, proved or
// announced for an inbox, and these pin its absence.
//
// app.js cannot be imported under Node (its module graph needs the
// browser's importmap): the source is read, and the methods that would make
// an inbox are run against stubs (test_app_source.mjs).

import assert from "node:assert/strict";
import test from "node:test";

import { app, compile, install, methodBody } from "./test_app_source.mjs";
import * as Rfed from "./lib/rfed.js";

/** app.js without its comment lines and its comment blocks that open a
 *  line, so what the comments say of the old protocol is not read as code. */
const code = app.replace(/^\s*\/\*[\s\S]*?\*\//gm, "").replace(/^\s*\/\/.*$/gm, "");

/** Every `<callee>(...)` call in app.js, as the source of its arguments. */
function calls(callee) {
    const found = [];
    for (let at = app.indexOf(`${callee}(`); at !== -1; at = app.indexOf(`${callee}(`, at + 1)) {
        let depth = 0;
        for (let i = at + callee.length; i < app.length; i++) {
            if (app[i] === "(") depth++;
            else if (app[i] === ")" && --depth === 0) { found.push(app.slice(at + callee.length + 1, i)); break; }
        }
    }
    return found;
}

test("app.js registers no rfed.delivery: every destination it registers is outbound, and its only RFed one is the node's rfed.link", () => {
    const registrations = calls(".registerDestination");
    assert.ok(registrations.length > 0, "the registrations are found");
    for (const args of registrations) {
        assert.match(args, /Destination\.OUT/, `an inbound destination is registered: registerDestination(${args})`);
    }
    const rfed = registrations.filter((args) => /"rfed"/.test(args));
    assert.deepEqual(rfed.map((args) => args.replace(/\s+/g, " ").trim()),
        ['identity, Destination.OUT, Destination.SINGLE, "rfed", ...aspects'],
        "the one RFed destination is _getRfedDest's");
    assert.doesNotMatch(code, /"rfed",\s*"delivery"|_rfedDeliveryDest|deliveryDest\.(on|announce)\(/,
        "no rfed.delivery destination is registered, listened on or announced");

    // _getRfedDest is reached only from _ensureRfedLink, and _ensureRfedLink
    // only for "link": its callers pass ["link"], RFED_PERSISTENT_KEYS
    // (["link"]) split, or its own aspects again.
    assert.equal(calls("_getRfedDest").filter((args) => args !== "aspects").length, 0);
    assert.equal(calls("this._getRfedDest").length, 1, "one call site");
    assert.match(methodBody("_ensureRfedLink(aspects)"), /const destination = this\._getRfedDest\(aspects\);/);
    for (const args of calls("this._ensureRfedLink")) {
        assert.ok(['["link"]', 'key.split(".")', "aspects"].includes(args), `_ensureRfedLink(${args})`);
    }
    assert.match(app, /\nconst RFED_PERSISTENT_KEYS = \["link"\];\n/);
});

test("the one RFed destination the client makes is the node's rfed.link, outbound, under the node's identity", () => {
    const registered = [];
    const Destination = { OUT: "OUT", IN: "IN", SINGLE: "SINGLE" };
    const node = { hash: Buffer.alloc(16, 0x5b), getPublicKey: () => Buffer.alloc(64, 0x5b) };
    const Identity = { fromPublicKey: () => node };
    const self = {
        _cfg: { rfedNodeHash: node.hash.toString("hex"), rfedNodePubKey: "5b".repeat(64) },
        _rns: { registerDestination: (...args) => { registered.push(args); return { args }; } },
    };
    // The held link's is the node in use's (home, with no backup in use):
    // _rfedDestOf makes it from the key its announce gave (_rfedKeyOf).
    const env = { Destination, Identity, Buffer, Rfed };
    install(self, env, ["_rfedNodeInUse()", "_rfedDestOf(node, aspects = [Rfed.LINK_ASPECT])", "_rfedKeyOf(node)"]);
    const getRfedDest = compile("_getRfedDest(aspects)", env)(self);
    getRfedDest(["link"]);
    assert.deepEqual(registered, [[node, "OUT", "SINGLE", "rfed", "link"]]);
    // A node beside it (the backup, RFed.md §7.3) gets its own, under its own identity.
    registered.length = 0;
    self._nodesHeard = { get: (n) => (n === "77".repeat(16) ? { key: "77".repeat(64) } : null) };
    self._backup = { publicKey: () => null };
    const other = { hash: Buffer.alloc(16, 0x77), getPublicKey: () => Buffer.alloc(64, 0x77) };
    const fromKey = (key) => (key.equals(Buffer.alloc(64, 0x77)) ? other : node);
    install(self, { ...env, Identity: { fromPublicKey: fromKey } }, ["_rfedDestOf(node, aspects = [Rfed.LINK_ASPECT])"]);
    self._rfedDestOf("77".repeat(16));
    assert.deepEqual(registered, [[other, "OUT", "SINGLE", "rfed", "link"]]);
    assert.throws(() => self._rfedDestOf("88".repeat(16)), /RFed node identity is not known yet/, "no key heard or kept: no link");
});

test("app.js announces only lxmf.delivery, hears only rfed.link of RFed's addresses, and proves no RFed packet", () => {
    // The announce: the LXMF router's own (lxmf.delivery), and nothing else.
    let announced = 0;
    const self = {
        _lxmfRouter: { announce: () => { announced++; } },
        _rns: { interfaces: [{ isRegistered: true, isDown: false }], registerDestination: () => assert.fail("the announce registers nothing") },
    };
    compile("_announce()", { console: { log() {}, warn() {} } })(self)();
    assert.equal(announced, 1, "one announce, the router's");
    assert.deepEqual(methodBody("_announce()").match(/\.announce\(/g), [".announce("], "and no other destination is announced");

    // The announces heard: RFed's only address is rfed.link (RFed.md §2).
    assert.deepEqual(calls("this._rns.registerAnnounceHandler").map((args) => args.match(/^"([^"]+)"/)?.[1]),
        ["lxmf.propagation", "lxmf.delivery", "rfed.link"]);

    // The old handler proved each rfed.delivery packet; nothing in app.js
    // proves a packet now (LXMF proves its own deliveries, lib/rns/lxmf).
    assert.doesNotMatch(code, /packet\.prove\(/);
});
