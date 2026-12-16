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

import { app, compile, constValue, install, methodBody, failOnSilentThrows } from "./test_app_source.mjs";
import * as Rfed from "./lib/rfed.js";
import { Identity } from "./lib/reticulum/index.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf, destinationHash, identityHash, nameHash } from "./lib/hashes.js";

failOnSilentThrows();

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

test("app.js registers no rfed.delivery: it adds no destination of its own, and its only RFed address is the node's rfed.link", () => {
    // The device's one inbox is lib/lxmf's lxmf.delivery, which the client
    // adds; app.js adds none itself (lib/reticulum addDestination).
    assert.deepEqual(calls(".addDestination"), [], "app.js adds no destination of its own");
    // The RFed keys it gives the endpoint are rfed.link's (_knowRfedNodes).
    const remembered = calls(".remember");
    assert.ok(remembered.length > 0, "the keys given to the endpoint are found");
    const rfed = remembered.filter((args) => /rfed/.test(args));
    assert.deepEqual(rfed.map((args) => args.replace(/\s+/g, " ").trim()),
        ['{ publicKey: fromHex(pubKeyHex), name: "rfed.link" }'],
        "the one RFed address is _knowRfedNodes's: rfed.link");
    assert.doesNotMatch(code, /"rfed",\s*"delivery"|"rfed\.delivery"|_rfedDeliveryDest|deliveryDest\.(on|announce)\(/,
        "no rfed.delivery destination is registered, listened on or announced");

    // _getRfedDest is reached only from _ensureRfedLink, which makes only
    // rfed.link: neither takes an argument.
    assert.equal(calls("_getRfedDest").filter((args) => args !== "").length, 0);
    assert.equal(calls("this._getRfedDest").length, 1, "one call site");
    assert.match(methodBody("_ensureRfedLink()"), /const key = "link";[\s\S]*destination = this\._getRfedDest\(\);/);
    for (const args of calls("this._ensureRfedLink")) {
        assert.equal(args, "", `_ensureRfedLink(${args})`);
    }
    assert.match(app, /\nconst RFED_PERSISTENT_KEYS = \["link"\];\n/);
});

test("the one RFed destination the client makes is the node's rfed.link, under the node's identity", async () => {
    const node = await Identity.create();
    const other = await Identity.create();
    const looked = [];
    const remembered = [];
    const self = {
        _cfg: { rfedNodeHash: node.hashHex, rfedNodePubKey: toHex(node.publicKey) },
        _endpoint: {
            known: (hash) => { looked.push(toHex(hash)); return { hash }; },
            remember: async (given) => { remembered.push({ ...given, publicKey: toHex(given.publicKey) }); },
        },
        _nodesHeard: { get: () => null },
        _backup: { publicKey: () => null },
        _backupNode: () => null,
    };
    // The held link's is the node in use's (home, with no backup in use):
    // _rfedDestOf finds it from the key its announce gave (_rfedKeyOf).
    const env = { fromHex, toHex, identityHash, destinationHash, Rfed, console: { warn() {} } };
    install(self, env, ["_rfedNodeInUse()", "_rfedDestOf(node)", "_rfedKeyOf(node)", "_getRfedDest()", "async _knowRfedNodes()"]);
    self._getRfedDest();
    assert.deepEqual(looked, [addressHexOf(node.publicKey, "rfed.link")]);
    // The kept key reaches the endpoint as rfed.link's, and nothing else.
    await self._knowRfedNodes();
    assert.deepEqual(remembered, [{ publicKey: toHex(node.publicKey), name: "rfed.link" }]);

    // A node beside it (the backup, RFed.md §7.3) gets its own, under its own identity.
    looked.length = 0;
    remembered.length = 0;
    self._nodesHeard = { get: (n) => (n === other.hashHex ? { key: toHex(other.publicKey) } : null) };
    self._rfedDestOf(other.hashHex);
    assert.deepEqual(looked, [addressHexOf(other.publicKey, "rfed.link")]);
    self._backupNode = () => other.hashHex;
    await self._knowRfedNodes();
    assert.deepEqual(remembered, [{ publicKey: toHex(node.publicKey), name: "rfed.link" }, { publicKey: toHex(other.publicKey), name: "rfed.link" }]);
    assert.throws(() => self._rfedDestOf("88".repeat(16)), /RFed node identity is not known yet/, "no key heard or kept: no link");
    self._nodesHeard = { get: () => ({ key: toHex(other.publicKey) }) };
    assert.throws(() => self._rfedDestOf("88".repeat(16)), /does not match/, "a key that is not the node's: no link");
});

test("app.js announces only lxmf.delivery, hears only rfed.link of RFed's addresses, and proves no RFed packet", () => {
    // The announce: lib/lxmf's client's own (lxmf.delivery), and nothing else.
    let announced = 0;
    const self = {
        _lxmf: { announceIfDue: async (iface) => { assert.equal(iface, self._iface); announced++; } },
        _iface: { isRegistered: true, isDown: false },
        _stampOwnDestination() {}, _stampDistro() {},
    };
    compile("_announce(force = false)", { console: { log() {}, warn() {} }, OwnNames: { announce: null } })(self)();
    assert.equal(announced, 1, "one look, the client's");
    assert.deepEqual(methodBody("_announce(force = false)").match(/[\w.]+\.announce\w*\(/g), ["this._lxmf.announce(", "this._lxmf.announceIfDue("], "and no other destination is announced");

    // The announces heard: the endpoint's one listener tells them apart by
    // name, and RFed's only address is rfed.link (RFed.md §2).
    assert.equal(code.match(/\.on\("announce"/g).length, 1, "one announce listener");
    const heard = [];
    const hearer = {
        _onPropagationAnnounce: () => heard.push("lxmf.propagation"),
        _onDeliveryAnnounce: () => heard.push("lxmf.delivery"),
        _onRfedLinkAnnounce: () => heard.push("rfed.link"),
    };
    const NAME_HASH = constValue("NAME_HASH", { toHex, nameHash });
    const onAnnounce = compile("_onAnnounce(announce)", { toHex, NAME_HASH })(hearer);
    for (const name of ["lxmf.propagation", "lxmf.delivery", "rfed.link", "rfed.delivery", "rfed.notify", "nomadnetwork.node"]) {
        onAnnounce({ nameHash: nameHash(name), destinationHash: new Uint8Array(16) });
    }
    assert.deepEqual(heard, ["lxmf.propagation", "lxmf.delivery", "rfed.link"]);

    // The old handler proved each rfed.delivery packet; nothing in app.js
    // proves a packet now (lib/lxmf proves its own deliveries).
    assert.doesNotMatch(code, /packet\.prove\(/);
});
