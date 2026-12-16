/**
 * REGRESSION GUARD — the lxmf.delivery announce app_data.
 *
 * LXMF 1.1 announces `[display_name, stamp_cost, supported_functionality]`
 * and senders read SF_COMPRESSION from the third element to decide whether a
 * Resource may be compressed. This client cannot decompress, so the third
 * element is always an empty list. Until 2026-09-23 it announced the display
 * name and short hash as raw bytes, which peers read as "supports
 * compression": a phone's 650-character message arrived as a compressed
 * Resource and was rejected.
 *
 * The first element is the Announce Display Name (LXMF-rust/DISPLAY_NAMES.md
 * §2.2): bin when the user has set one, nil otherwise — `[announce_name |
 * nil, nil, []]`, and `[announce_name | nil, nil, [0xD0]]` for the distro.
 * Nothing personal is announced unless the user fills in that public field.
 *
 * Run: node --test announce_app_data.test.mjs
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Identity } from "./lib/reticulum/index.js";
import { decode, encode } from "./lib/reticulum/msgpack.js";
import { concat, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { LxmfClient, DISTRO_MARK, deliveryAppData, readDeliveryAppData } from "./lib/lxmf/index.js";
import { FIELD_CUSTOM_TYPE, FIELD_CUSTOM_DATA, DISTRO_TRANSFER_TYPE, distroTransferKeyFromFields } from "./lib/message_fields.js";
import * as Rfed from "./lib/rfed.js";
import { ALICE, DISTRO_APP_DATA_METHODS, install, keptStampOf, memoryStorage, stampEnv, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const app = await readFile(new URL("./app.js", import.meta.url), "utf8");

/** lib/lxmf's client, over a delivery destination that keeps what it is given. */
function makeClient(displayName = null) {
    const announced = [];
    const client = new LxmfClient({ endpoint: { log() {}, clock: { now: () => 0 } }, identity: null, displayName });
    client.delivery = { stamp: null, announce: async (appData) => { announced.push(Buffer.from(appData)); return appData; } };
    return { announce: () => client.announce(), client, announced };
}

test("the client announces [nil, nil, []] while no Announce Display Name is set", async () => {
    const { announce, announced } = makeClient();
    await announce();
    assert.equal(announced.length, 1);
    assert.equal(announced[0].toString("hex"), "93c0c090", "exactly [nil, nil, []]");
    const back = decode(announced[0]);
    assert.equal(back.length, 3);
    assert.equal(back[0], null); assert.equal(back[1], null);
    assert.deepEqual(Array.from(back[2]), [], "empty supported-functionality list: no SF_COMPRESSION");
    assert.equal(readDeliveryAppData(announced[0]).compression, false, "senders read: no compression");
});

test("with an Announce Display Name the first element is that name as bin, at its next announce", async () => {
    const { announce, client, announced } = makeClient();
    client.displayName = "Alice";
    await announce();
    const packed = announced[0];
    assert.equal(packed.toString("hex"), "93c405416c696365c090", "[bin \"Alice\", nil, []]");
    assert.equal(readDeliveryAppData(packed).displayName, "Alice", "readers see the name");
    assert.equal(readDeliveryAppData(packed).stockDisplayName, "Alice", "stock LXMF's reading too");
    client.displayName = null;
    await announce();
    assert.equal(announced[1].toString("hex"), "93c0c090", "cleared: the next announce is anonymous again");
    client.displayName = "";
    await announce();
    assert.equal(announced[2].toString("hex"), "93c0c090", "an empty name is no name");
});

test("app.js hands the client the Announce Display Name, and only that name", () => {
    assert.doesNotMatch(app, /_lxmf\??\.announce\([^)]/, "no name passed to announce() itself");
    assert.match(app, /new LxmfClient\(\{[\s\S]{0,400}?displayName: OwnNames\.announce,/, "the client is made with it");
    assert.match(app, /this\._lxmf\.displayName = OwnNames\.announce;\n\s+const announced = force \? this\._lxmf\.announce\(\) : this\._lxmf\.announceIfDue\(iface\);/, "set before each look and each announce");
    const apply = app.slice(app.indexOf("\n    applyAnnounceName() {"));
    assert.match(apply.slice(0, 600), /if \(this\._lxmf\) this\._lxmf\.displayName = OwnNames\.announce;/, "a change applies at once");
    assert.doesNotMatch(app, /displayName(:| =) OwnNames\.(message|channel)/, "never the message or channel name");
});

/*
 * DISTRO FLAG AND TRANSFER FIELDS — RFed SPEC §17.10 / §17.9.
 *
 * A distro address is recognised only by SF_RFED_DISTRO (0xD0) in the
 * supported_functionality list of its lxmf.delivery announce, whose app_data
 * is exactly [nil, nil, [0xD0]]. An lxma://hash:pubkey link carries a key and
 * nothing more. The identity transfer uses upstream's FIELD_CUSTOM_TYPE /
 * FIELD_CUSTOM_DATA pair; 0x0D is upstream FIELD_EVENT and is never used.
 */

test("an announce is a Distro's only for SF_RFED_DISTRO in the third element (lib/lxmf readDeliveryAppData)", () => {
    const distro = (appData) => readDeliveryAppData(appData).distro;
    assert.equal(DISTRO_MARK, 0xD0);
    assert.equal(distro(encode([null, null, [0xD0]])), true);
    assert.equal(distro(encode(["name", 8, [0x01, 0xD0]])), true, "alongside other flags");
    assert.equal(distro(encode([null, null, []])), false);
    assert.equal(distro(encode([null, null, [0]])), false);
    assert.equal(distro(encode([null, null])), false, "short list");
    assert.equal(distro(encode([null, null, 0xD0])), false, "third element not a list");
    assert.equal(distro(Buffer.from("Alice")), false, "original raw-bytes format");
    assert.equal(distro(Buffer.alloc(0)), false);
    assert.equal(distro(undefined), false);
    assert.equal(distro(null), false);
});

test("an unnamed distro announce carries no display name", () => {
    assert.equal(readDeliveryAppData(encode([null, null, [0xD0]])).displayName, null);
});

/**
 * The real _publishDistroAnnounce and _distroAppData over a real Distro
 * identity (Alice), the request going through the real _rfedAsk: the
 * app_data inside the announce it hands the node, `/distro/announce
 * [announce, false]` (RFed.md §5.2), checked to be what the Distro's
 * signature covers, and given without the network stamp at its end.
 */
async function distroAppData(announceName) {
    const distro = await Identity.fromPrivateKey(fromHex(ALICE.privateKey));
    const address = Rfed.distroAddress(distro.hash);
    const asked = [];
    const storage = memoryStorage();
    storage.sSet("distro_announce_stamp", keptStampOf(ALICE));
    const env = {
        DistroManager: { has: true, identity: distro, hash: distro.hashHex, lxmfDeliveryHash: address },
        ...stampEnv(), Rfed, Buffer, Date, sSet: storage.sSet, sGet: storage.sGet,
        OwnNames: { announce: announceName }, console: { log() {}, warn() {}, error() {} },
    };
    const self = {
        _endpoint: {}, _cfg: { rfedNodeHash: "ab".repeat(16) }, _rfedCarrier: () => null,
        _rfedRequest: async (path, packed) => { asked.push([path, Rfed.decode(packed)]); return [true]; },
        _closeRefusedRfedLink: () => assert.fail("an accepted announce closes nothing"),
    };
    install(self, env, [
        'async _publishDistroAnnounce(why = "")', ...DISTRO_APP_DATA_METHODS,
        "async _rfedAsk(path, packedValue)", "_rfedRefusalClosesLink(read, what)", "_rfedNodeInUse()",
    ]);
    assert.equal(await self._publishDistroAnnounce("a test"), true);
    assert.equal(asked.length, 1, "one request");
    const [path, value] = asked[0];
    assert.equal(path, "/distro/announce");
    assert.ok(Array.isArray(value) && value.length === 2 && value[0] instanceof Uint8Array, "[bin announce, ratchet]");
    assert.equal(value[1], false, "no ratchet");
    // public key (64) | name hash (10) | random hash (10) | signature (64) | app_data
    const announce = Buffer.from(value[0]);
    assert.equal(toHex(announce.subarray(0, 64)), toHex(distro.publicKey), "the Distro's own key");
    const head = announce.subarray(0, 84);
    const signature = announce.subarray(84, 148);
    const appData = announce.subarray(148);
    assert.ok(await distro.verify(concat(fromHex(address), head, appData), signature),
        "the app_data is what the Distro signed");
    assert.equal(storage.sGet("rfedDistroAnnounced").appData, appData.toString("hex"), "what it said is kept for §5.2's rules");
    assert.equal(appData.subarray(-18).toString("hex"), `c100${ALICE.stamp}0000`, "its network stamp (LXMF_BEHAVIOUR.md §4.1)");
    return appData.subarray(0, -18);
}

test("_publishDistroAnnounce signs [announce_name | nil, nil, [SF_RFED_DISTRO]]", async () => {
    const unnamed = await distroAppData(null);
    assert.equal(unnamed.toString("hex"), "93c0c091ccd0", "[nil, nil, [0xD0]]");
    assert.equal(readDeliveryAppData(unnamed).distro, true);
    const named = await distroAppData("Alice");
    assert.equal(named.toString("hex"), "93c405416c696365c091ccd0", "[bin \"Alice\", nil, [0xD0]]");
    assert.equal(readDeliveryAppData(named).distro, true, "still recognised as a distro");
    assert.equal(readDeliveryAppData(named).displayName, "Alice");
});

test("an lxma:// link does not make a contact a distro", () => {
    assert.doesNotMatch(app, /isDistro = true/, "nothing infers isDistro from the link format");
    const updater = app.slice(app.indexOf("updateFromAnnounce(destHash, announce) {"));
    assert.match(updater.slice(0, 1500), /const read = readDeliveryAppData\(announce\.appData, \{ address: fromHex\(destHash\) \}\);[\s\S]*c\.isDistro = read\.distro;/,
        "the announce is the source of truth");
});

test("the identity transfer uses the custom field pair, never 0x0D", () => {
    assert.equal(FIELD_CUSTOM_TYPE, 0xFB);
    assert.equal(FIELD_CUSTOM_DATA, 0xFC);
    assert.equal(DISTRO_TRANSFER_TYPE, "rfed.distro.transfer");
    assert.doesNotMatch(app, /FIELD_DISTRO_ID|fields\.(get|set)\(0x0D/i);

    const key = "ab".repeat(64);
    const sent = new Map([[FIELD_CUSTOM_TYPE, DISTRO_TRANSFER_TYPE], [FIELD_CUSTOM_DATA, key]]);
    const received = decode(encode(sent));
    assert.equal(distroTransferKeyFromFields(received), key);

    // A peer may send msgpack bin rather than str.
    const asBin = new Map([
        [FIELD_CUSTOM_TYPE, Buffer.from(DISTRO_TRANSFER_TYPE)],
        [FIELD_CUSTOM_DATA, Buffer.from(key)],
    ]);
    assert.equal(distroTransferKeyFromFields(decode(encode(asBin))), key);

    assert.equal(distroTransferKeyFromFields(new Map([[0x0D, key]])), null, "0x0D is FIELD_EVENT, not a transfer");
    assert.equal(distroTransferKeyFromFields(new Map([[FIELD_CUSTOM_TYPE, "other"], [FIELD_CUSTOM_DATA, key]])), null);
    assert.equal(distroTransferKeyFromFields(null), null);
});

test("a transfer is read only from a msgpack str or bin, as Android (getString) and iOS (readStringOrBin) read it: a 0xFB or 0xFC of any other type is none; the fields are found by integer value, a BigInt key (uint 64) included", () => {
    const key = "ab".repeat(64);
    const T = FIELD_CUSTOM_TYPE, D = FIELD_CUSTOM_DATA, TYPE = DISTRO_TRANSFER_TYPE;
    for (const bad of [5, 0, 1.5, true, false, [key], new Map([[1, key]]), { key }]) {
        assert.equal(distroTransferKeyFromFields(new Map([[T, TYPE], [D, bad]])), null, `0xFC = ${JSON.stringify(bad)}`);
    }
    assert.equal(distroTransferKeyFromFields(new Map([[T, TYPE], [D, null]])), null, "0xFC nil");
    for (const bad of [[TYPE], new Map([[0, TYPE]]), 7]) {
        assert.equal(distroTransferKeyFromFields(new Map([[T, bad], [D, key]])), null, `0xFB = ${String(bad)}`);
    }
    assert.equal(distroTransferKeyFromFields(new Map([[251n, TYPE], [252n, key]])), key, "uint 64 keys, as BigInts");
    assert.equal(distroTransferKeyFromFields(new Map([[T, Buffer.from(TYPE)], [D, Buffer.from(key)]])), key, "bin");
});
