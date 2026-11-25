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
import MsgPack from "./lib/rns/msgpack.js";
import Identity from "./lib/rns/identity.js";
import LXMF from "./lib/rns/lxmf/lxmf.js";
import LXMRouter from "./lib/rns/lxmf/lxmf_router.js";
import EventEmitter from "./lib/rns/utils/events.js";
import * as Rfed from "./lib/rfed.js";
import { install, memoryStorage } from "./test_app_source.mjs";

const app = await readFile(new URL("./app.js", import.meta.url), "utf8");

function makeRouter() {
    const announced = [];
    const destination = new EventEmitter();
    destination.hash = Buffer.alloc(16, 7);
    destination.announce = (appData) => announced.push(Buffer.from(appData));
    const router = new LXMRouter({ registerDestination: () => destination }, { hash: Buffer.alloc(16) });
    return { router, announced };
}

test("the router announces [nil, nil, []] while no Announce Display Name is set", () => {
    const { router, announced } = makeRouter();
    router.announce();
    assert.equal(announced.length, 1);
    assert.equal(announced[0].toString("hex"), "93c0c090", "exactly [nil, nil, []]");
    const back = MsgPack.unpack(announced[0]);
    assert.equal(back.length, 3);
    assert.equal(back[0], null); assert.equal(back[1], null);
    assert.deepEqual(Array.from(back[2]), [], "empty supported-functionality list: no SF_COMPRESSION");
});

test("with an Announce Display Name the first element is that name as bin, at once", () => {
    const { router, announced } = makeRouter();
    router.setAnnounceName("Alice");
    router.announce();
    const packed = announced[0];
    assert.equal(packed.toString("hex"), "93c405416c696365c090", "[bin \"Alice\", nil, []]");
    assert.equal(LXMF.displayNameFromAppData(packed), "Alice", "upstream readers see the name");
    router.setAnnounceName(null);
    router.announce();
    assert.equal(announced[1].toString("hex"), "93c0c090", "cleared: the next announce is anonymous again");
    router.setAnnounceName("");
    router.announce();
    assert.equal(announced[2].toString("hex"), "93c0c090", "an empty name is no name");
});

test("app.js hands the router the Announce Display Name, and only that name", () => {
    assert.doesNotMatch(app, /_lxmfRouter\.announce\(Buffer/, "no name passed to announce() itself");
    assert.match(app, /_lxmfRouter\.announce\(\)/);
    assert.match(app, /this\._lxmfRouter\.setAnnounceName\(OwnNames\.announce\);/, "set before the first announce");
    const apply = app.slice(app.indexOf("\n    applyAnnounceName() {"));
    assert.match(apply.slice(0, 600), /this\._lxmfRouter\?\.setAnnounceName\(OwnNames\.announce\)/, "a change applies at once");
    assert.doesNotMatch(app, /setAnnounceName\(OwnNames\.(message|channel)\)/, "never the message or channel name");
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

test("distroFromAppData is true only for SF_RFED_DISTRO in the third element", () => {
    assert.equal(LXMF.SF_RFED_DISTRO, 0xD0);
    assert.equal(LXMF.distroFromAppData(MsgPack.pack([null, null, [0xD0]])), true);
    assert.equal(LXMF.distroFromAppData(MsgPack.pack(["name", 8, [0x01, 0xD0]])), true, "alongside other flags");
    assert.equal(LXMF.distroFromAppData(MsgPack.pack([null, null, []])), false);
    assert.equal(LXMF.distroFromAppData(MsgPack.pack([null, null, [0]])), false);
    assert.equal(LXMF.distroFromAppData(MsgPack.pack([null, null])), false, "short list");
    assert.equal(LXMF.distroFromAppData(MsgPack.pack([null, null, 0xD0])), false, "third element not a list");
    assert.equal(LXMF.distroFromAppData(Buffer.from("Alice")), false, "original raw-bytes format");
    assert.equal(LXMF.distroFromAppData(Buffer.alloc(0)), false);
    assert.equal(LXMF.distroFromAppData(undefined), false);
    assert.equal(LXMF.distroFromAppData(null), false);
});

test("an unnamed distro announce carries no display name", () => {
    assert.equal(LXMF.displayNameFromAppData(MsgPack.pack([null, null, [0xD0]])), null);
});

/**
 * The real _publishDistroAnnounce and _distroAppData over a real Distro
 * identity, the request going through the real _rfedAsk: the app_data
 * inside the announce it hands the node, `/distro/announce [announce,
 * false]` (RFed.md §5.2), checked to be what the Distro's signature covers.
 */
async function distroAppData(announceName) {
    const distro = Identity.create();
    const address = Rfed.distroAddress(distro.hash);
    const asked = [];
    const storage = memoryStorage();
    const env = {
        DistroManager: { has: true, identity: distro, hash: distro.hash.toString("hex"), lxmfDeliveryHash: address },
        Rfed, MsgPack, Buffer, LXMF, Date, sSet: storage.sSet,
        OwnNames: { announce: announceName }, console: { log() {}, warn() {}, error() {} },
    };
    const self = {
        _rns: {}, _cfg: { rfedNodeHash: "ab".repeat(16) },
        _rfedRequest: async (path, packed) => { asked.push([path, Rfed.decode(packed)]); return [true]; },
        _closeRefusedRfedLink: () => assert.fail("an accepted announce closes nothing"),
    };
    install(self, env, [
        'async _publishDistroAnnounce(why = "")', "_distroAppData()",
        "async _rfedAsk(path, packedValue)", "_rfedRefusalClosesLink(read, what)", "_rfedNodeInUse()",
    ]);
    assert.equal(await self._publishDistroAnnounce("a test"), true);
    assert.equal(asked.length, 1, "one request");
    const [path, value] = asked[0];
    assert.equal(path, "/distro/announce");
    assert.ok(Array.isArray(value) && value.length === 2 && Buffer.isBuffer(value[0]), "[bin announce, ratchet]");
    assert.equal(value[1], false, "no ratchet");
    // public key (64) | name hash (10) | random hash (10) | signature (64) | app_data
    const announce = value[0];
    assert.equal(announce.subarray(0, 64).toString("hex"), distro.getPublicKey().toString("hex"), "the Distro's own key");
    const head = announce.subarray(0, 84);
    const signature = announce.subarray(84, 148);
    const appData = announce.subarray(148);
    assert.ok(distro.validate(signature, Buffer.concat([Buffer.from(address, "hex"), head, appData])),
        "the app_data is what the Distro signed");
    assert.equal(storage.sGet("rfedDistroAnnounced").appData, appData.toString("hex"), "what it said is kept for §5.2's rules");
    return appData;
}

test("_publishDistroAnnounce signs [announce_name | nil, nil, [SF_RFED_DISTRO]]", async () => {
    const unnamed = await distroAppData(null);
    assert.equal(unnamed.toString("hex"), "93c0c091ccd0", "[nil, nil, [0xD0]]");
    assert.equal(LXMF.distroFromAppData(unnamed), true);
    const named = await distroAppData("Alice");
    assert.equal(named.toString("hex"), "93c405416c696365c091ccd0", "[bin \"Alice\", nil, [0xD0]]");
    assert.equal(LXMF.distroFromAppData(named), true, "still recognised as a distro");
    assert.equal(LXMF.displayNameFromAppData(named), "Alice");
});

test("an lxma:// link does not make a contact a distro", () => {
    assert.doesNotMatch(app, /isDistro = true/, "nothing infers isDistro from the link format");
    const updater = app.slice(app.indexOf("updateFromAnnounce(destHash, announce) {"));
    assert.match(updater.slice(0, 1500), /LXMF\.distroFromAppData\(announce\.appData\)/,
        "the announce is the source of truth");
});

test("the identity transfer uses the custom field pair, never 0x0D", () => {
    assert.equal(LXMF.FIELD_CUSTOM_TYPE, 0xFB);
    assert.equal(LXMF.FIELD_CUSTOM_DATA, 0xFC);
    assert.equal(LXMF.DISTRO_TRANSFER_TYPE, "rfed.distro.transfer");
    assert.doesNotMatch(app, /FIELD_DISTRO_ID|fields\.(get|set)\(0x0D/i);

    const key = "ab".repeat(64);
    const sent = new Map([[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_TRANSFER_TYPE], [LXMF.FIELD_CUSTOM_DATA, key]]);
    const received = MsgPack.unpack(MsgPack.pack(sent));
    assert.equal(LXMF.distroTransferKeyFromFields(received), key);

    // A peer may send msgpack bin rather than str.
    const asBin = new Map([
        [LXMF.FIELD_CUSTOM_TYPE, Buffer.from(LXMF.DISTRO_TRANSFER_TYPE)],
        [LXMF.FIELD_CUSTOM_DATA, Buffer.from(key)],
    ]);
    assert.equal(LXMF.distroTransferKeyFromFields(MsgPack.unpack(MsgPack.pack(asBin))), key);

    assert.equal(LXMF.distroTransferKeyFromFields(new Map([[0x0D, key]])), null, "0x0D is FIELD_EVENT, not a transfer");
    assert.equal(LXMF.distroTransferKeyFromFields(new Map([[LXMF.FIELD_CUSTOM_TYPE, "other"], [LXMF.FIELD_CUSTOM_DATA, key]])), null);
    assert.equal(LXMF.distroTransferKeyFromFields(null), null);
});

test("a transfer is read only from a msgpack str or bin, as Android (getString) and iOS (readStringOrBin) read it: a 0xFB or 0xFC of any other type is none; the fields are found by integer value, a BigInt key (uint 64) included", () => {
    const key = "ab".repeat(64);
    const T = LXMF.FIELD_CUSTOM_TYPE, D = LXMF.FIELD_CUSTOM_DATA, TYPE = LXMF.DISTRO_TRANSFER_TYPE;
    for (const bad of [5, 0, 1.5, true, false, [key], new Map([[1, key]]), { key }]) {
        assert.equal(LXMF.distroTransferKeyFromFields(new Map([[T, TYPE], [D, bad]])), null, `0xFC = ${JSON.stringify(bad)}`);
    }
    assert.equal(LXMF.distroTransferKeyFromFields(new Map([[T, TYPE], [D, null]])), null, "0xFC nil");
    for (const bad of [[TYPE], new Map([[0, TYPE]]), 7]) {
        assert.equal(LXMF.distroTransferKeyFromFields(new Map([[T, bad], [D, key]])), null, `0xFB = ${String(bad)}`);
    }
    assert.equal(LXMF.distroTransferKeyFromFields(new Map([[251n, TYPE], [252n, key]])), key, "uint 64 keys, as msgpackr gives them");
    assert.equal(LXMF.distroTransferKeyFromFields(new Map([[T, Buffer.from(TYPE)], [D, Buffer.from(key)]])), key, "bin");
});
