/**
 * DISTRO SYNC — what a device owes its distro D, and how it is sent.
 *
 * A device's own messages to its distro D, the §17.11 sent-copy and the
 * §17.12 membership message C (both: James, 2026-10-10, Q1), are sealed for
 * D once, when they are owed, so every send of one carries the same bytes.
 * Since RFed version 3 (RFed-spec-next RFed.md §5.5) each goes as Distro
 * Sync: `/distro/sync` on rfed.link, whose data is the mark
 * `rfed.distro.sync`, the message for D as LXMF would upload it (its sealed
 * bytes), and LXMF's propagation stamp over both at the RFed node's LXMF
 * cost less its flexibility; the node's `[true]` proves it. Until then each
 * went as an LXMF upload to the propagation node carrying the distro sync
 * proof of RFed-rust SPEC.md §17.13 (DISTRO-SYNC-PROOF-DESIGN.md §4, §5).
 * Here:
 *
 *   1. lib/distro_sync.js against the golden vector, LXMF-rust
 *      tests/distro_sync_vectors.json (copied as distro_sync_vectors.json,
 *      and checked against the original whenever ../LXMF-rust holds it): the
 *      signed bytes, the signature, the claim, and the envelope with and
 *      without it, byte for byte; the envelope's shape, every value native
 *      msgpack (CHECK_THESE_THINGS_FIRST §11); sealing, and every refusal.
 *      The page uses sealForSync alone now; the proof, the claim and the
 *      envelope are today's protocol, which version 3 does not read, and stay
 *      with their vectors until the stage that deletes today's protocol
 *      (APPS-NEW-PROTOCOL-PLAN.md §3, stage 8).
 *   2. The page (the shipped method bodies from app.js, test_app_source.mjs):
 *      both kinds sealed in the write that owes them, before anything is
 *      sent; every Distro Sync of an entry carrying the same sealed bytes,
 *      never encrypted again, stamped anew at the RFed node's own terms
 *      whatever node LXMF uses; a sent-copy owed to a distro given up still
 *      sealed for that distro; an entry owed before entries were sealed
 *      encrypted at each send; a message that cannot be sealed, and a sealed
 *      message kept broken (each said, and recorded as a "distro-sync-proof"
 *      Harness error, the message never lost); what is kept of today's proof
 *      never read; a stamp that cannot be made, terms not heard yet, and a
 *      Distro Sync the node does not take, each acted on and the message
 *      still owed; the builder byte for byte, and its stamp valid as LXMF
 *      validates a propagation stamp.
 *
 * Run: node --test distro_sync.test.mjs
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { Buffer } from "node:buffer";
import { sha256 } from "@noble/hashes/sha256";
import { hkdf } from "@noble/hashes/hkdf";
import Identity from "./lib/rns/identity.js";
import Destination from "./lib/rns/destination.js";
import Cryptography from "./lib/rns/cryptography.js";
import MsgPack from "./lib/rns/msgpack.js";
import LXMessage from "./lib/rns/lxmf/lxmf_message.js";
import LXMF from "./lib/rns/lxmf/lxmf.js";
import Link from "./lib/rns/link.js";
import { readHead, skipValue } from "./lib/rns/msgpack_raw.js";
import { channelSyncFields, readChannelSync } from "./lib/channel_sync.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { DistroOutbox, UnprovedUploads, channelSyncEntryId, sentCopyEntryId } from "./lib/distro_outbox.js";
import {
    DISTRO_SYNC_KEY, DISTRO_SYNC_SIGNED_LEN, buildSealedUpload, sealForSync, syncClaimFor, syncClaimRefusal, syncSignedBytes,
    syncTransientId,
} from "./lib/distro_sync.js";
import * as Rfed from "./lib/rfed.js";
import { install, memoryStorage, withoutBackup } from "./test_app_source.mjs";


const COPY = new URL("./distro_sync_vectors.json", import.meta.url);
const ORIGINAL = new URL("../LXMF-rust/tests/distro_sync_vectors.json", import.meta.url);
const V = JSON.parse(readFileSync(COPY, "utf8"));
const hex = (h) => Buffer.from(h, "hex");
const lxmfHash = (identity) => Destination.hash(identity, "lxmf", "delivery");
const D = Identity.fromPrivateKey(hex(V.distro.private_key_hex));
const SEALED = hex(V.sealed_hex);
const STAMP = hex(V.stamp_hex);
const SIG = hex(V.sig_hex);
const PUB = hex(V.distro.public_key_hex);

// ── 1. The golden vector (lib/distro_sync.js) ─────────────────────────────

test("the vectors here are LXMF-rust's own: distro_sync_vectors.json is a byte-for-byte copy of LXMF-rust tests/distro_sync_vectors.json", { skip: existsSync(ORIGINAL) ? false : "../LXMF-rust/tests/distro_sync_vectors.json is not in this tree: the copy is checked by its own bytes alone" }, () => {
    assert.equal(readFileSync(COPY, "utf8"), readFileSync(ORIGINAL, "utf8"), "the copy is stale: copy LXMF-rust tests/distro_sync_vectors.json again");
});

test("the golden vector's distro D: its key, identity hash and lxmf.delivery hash", () => {
    assert.equal(D.getPublicKey().toString("hex"), V.distro.public_key_hex);
    assert.equal(D.hash.toString("hex"), V.distro.identity_hash_hex);
    assert.equal(lxmfHash(D).toString("hex"), V.distro.lxmf_delivery_hash_hex);
    assert.equal(hex(V.packed_hex).subarray(0, 16).toString("hex"), V.distro.lxmf_delivery_hash_hex, "packed to D");
    assert.equal(SEALED.subarray(0, 16).toString("hex"), V.distro.lxmf_delivery_hash_hex, "sealed for D");
});

test("the golden vector: transient id, id, the 65 signed bytes and D's signature over them, byte for byte", () => {
    const transientId = syncTransientId(SEALED);
    assert.equal(transientId.toString("hex"), V.transient_id_hex, "SHA-256(sealed)");
    assert.equal(transientId.subarray(0, 16).toString("hex"), V.id_hex);
    const signed = syncSignedBytes(SEALED.subarray(0, 16), transientId);
    assert.equal(signed.length, DISTRO_SYNC_SIGNED_LEN);
    assert.equal(signed.toString("hex"), V.signed_hex);
    assert.equal(signed.subarray(0, 16).toString("ascii"), "rfed.distro.sync", "the tag");
    assert.equal(signed[16], 0x01, "the version at offset 16");
    assert.ok(signed.subarray(17, 33).equals(SEALED.subarray(0, 16)), "D_hash");
    assert.ok(signed.subarray(33).equals(transientId), "ends with the transient id");
    assert.equal(D.sign(signed).toString("hex"), V.sig_hex, "Ed25519 is deterministic: the same signature as Python and Rust");
    assert.equal(D.validate(SIG, signed), true);
    assert.throws(() => syncSignedBytes(SEALED.subarray(0, 15), transientId), /16 bytes/);
    assert.throws(() => syncSignedBytes(SEALED.subarray(0, 16), transientId.subarray(1)), /32 bytes/);
});

test("the golden vector: the claim, and the upload with it and without it, byte for byte", () => {
    const claim = syncClaimFor(SEALED, PUB, SIG);
    assert.deepEqual(claim.map((b) => b.toString("hex")), [V.id_hex, V.distro.public_key_hex, V.sig_hex]);
    assert.equal(syncClaimRefusal(claim, SEALED), null);
    assert.equal(Buffer.concat([SEALED, STAMP]).toString("hex"), V.lxmf_data_hex);
    const envelope = buildSealedUpload(SEALED, STAMP, claim, V.timebase);
    assert.equal(envelope.toString("hex"), V.envelope_hex);
    assert.equal(buildSealedUpload(SEALED, STAMP, null, V.timebase).toString("hex"), V.envelope_legacy_hex,
        "without a claim: LXMF's two-element upload, as every upload was before");
    // The extension is the envelope's third element, alone.
    let pos = readHead(envelope, 0).end;
    pos = skipValue(envelope, pos);
    pos = skipValue(envelope, pos);
    assert.equal(envelope.subarray(pos).toString("hex"), V.extension_hex);
});

test("the upload's shape: a three-element array whose third element is a map from the str key to native arrays of bin, nothing packed beforehand and wrapped in bin (CHECK_THESE_THINGS_FIRST §11)", () => {
    const envelope = buildSealedUpload(SEALED, STAMP, syncClaimFor(SEALED, PUB, SIG), V.timebase);
    assert.equal(envelope[0], 0x93, "fixarray(3)");
    const top = readHead(envelope, 0);
    let pos = top.end;
    assert.equal(envelope[pos], 0xcb, "the timebase is a float 64");
    pos = skipValue(envelope, pos);
    const messages = readHead(envelope, pos);
    assert.deepEqual([messages.kind, messages.count], ["array", 1], "an array of one message");
    const lxmfData = readHead(envelope, messages.end);
    assert.equal(lxmfData.kind, "bin");
    assert.equal(Buffer.from(lxmfData.raw).toString("hex"), V.lxmf_data_hex, "lxmf_data = sealed | stamp, as bin");
    pos = lxmfData.end;
    const extension = readHead(envelope, pos);
    assert.deepEqual([extension.kind, extension.count, envelope[pos]], ["map", 1, 0x81], "a fixmap of one key");
    const key = readHead(envelope, extension.end);
    assert.deepEqual([key.kind, Buffer.from(key.raw).toString(), envelope[extension.end]], ["str", DISTRO_SYNC_KEY, 0xb0], "the key, a fixstr(16)");
    const claims = readHead(envelope, key.end);
    assert.deepEqual([claims.kind, claims.count], ["array", 1], "an array of one claim, never a bin holding one");
    const claim = readHead(envelope, claims.end);
    assert.deepEqual([claim.kind, claim.count], ["array", 3], "a claim is fixarray(3)");
    let at = claim.end;
    const fields = [];
    for (let i = 0; i < 3; i++) {
        const field = readHead(envelope, at);
        fields.push([field.kind, field.raw.length]);
        at = field.end;
    }
    assert.deepEqual(fields, [["bin", 16], ["bin", 64], ["bin", 64]], "id, distro key and signature, each a bin");
    assert.equal(at, envelope.length, "nothing after the extension");
    // msgpackr reads it back as the reader rules expect: data[2] a Map.
    const data = MsgPack.unpack(envelope);
    assert.equal(data.length, 3);
    assert.ok(data[2] instanceof Map);
    assert.deepEqual(data[2].get(DISTRO_SYNC_KEY).map((c) => c.map((b) => Buffer.from(b).toString("hex"))), [[V.id_hex, V.distro.public_key_hex, V.sig_hex]]);
});

test("sealForSync: D_hash | D.encrypt(packed[16..]), once, and D's signature over it, which RFed would accept", () => {
    const packed = hex(V.packed_hex);
    const { sealed, sig } = sealForSync(D, packed);
    assert.ok(sealed.subarray(0, 16).equals(lxmfHash(D)), "sealed[0..16] == D_hash");
    assert.ok(D.decrypt(sealed.subarray(16)).equals(packed.subarray(16)), "D opens it to the packed message");
    assert.equal(sig.length, 64);
    assert.equal(D.validate(sig, syncSignedBytes(lxmfHash(D), syncTransientId(sealed))), true);
    assert.equal(syncClaimRefusal(syncClaimFor(sealed, PUB, sig), sealed), null, "a claim RFed accepts");
    // The message inside is D's, signed by D: LXMF's signature still validates.
    const hashed = Buffer.concat([packed.subarray(0, 32), packed.subarray(96)]);
    assert.ok(D.validate(packed.subarray(32, 96), Buffer.concat([hashed, Cryptography.fullHash(hashed)])));
    // Encryption is random: sealing again gives other bytes, so it is done once, when the message is owed.
    assert.ok(!sealForSync(D, packed).sealed.equals(sealed));
});

test("sealForSync refuses, with nothing made: an identity without D's private key, a message not addressed to D, one too short to be LXMF", () => {
    const packed = hex(V.packed_hex);
    assert.throws(() => sealForSync(Identity.fromPublicKey(PUB), packed), /no private key/);
    assert.throws(() => sealForSync(null, packed), /no private key/);
    assert.throws(() => sealForSync(Identity.create(), packed), /not addressed to the distro/);
    assert.throws(() => sealForSync(D, packed.subarray(0, 96)), /longer than 96 bytes/);
});

test("a claim RFed would refuse is refused here too, and never built: another identity's key, another message, no tag or version, a device key, a register-style signature, a wrong id, fields of the wrong size", () => {
    const transientId = syncTransientId(SEALED);
    const dHash = SEALED.subarray(0, 16);
    const id = transientId.subarray(0, 16);
    const other = Identity.create();
    const refusal = (claim) => syncClaimRefusal(claim, SEALED);
    assert.equal(refusal([id, PUB, SIG]), null);
    assert.equal(refusal([id, other.getPublicKey(), other.sign(syncSignedBytes(dHash, transientId))]), "distro key is not the message's destination");
    const elsewhere = Cryptography.fullHash(Buffer.from("another message"));
    assert.equal(refusal([id, PUB, D.sign(syncSignedBytes(dHash, elsewhere))]), "signature invalid", "a signature over another transient id");
    assert.equal(refusal([id, PUB, D.sign(Buffer.concat([dHash, transientId]))]), "signature invalid", "without the tag and version");
    assert.equal(refusal([id, PUB, Identity.create().sign(syncSignedBytes(dHash, transientId))]), "signature invalid", "a device's key");
    assert.equal(refusal([id, PUB, D.sign(Identity.create().getPublicKey())]), "signature invalid", "a register-style signature over a device_pubkey");
    assert.equal(refusal([Buffer.alloc(16, 1), PUB, SIG]), "id is not the message's");
    assert.equal(refusal([transientId.subarray(0, 15), PUB, SIG]), "not a claim");
    assert.equal(refusal([id, PUB.subarray(0, 63), SIG]), "not a claim");
    assert.equal(refusal([id, Buffer.concat([PUB, Buffer.alloc(1)]), SIG]), "not a claim");
    assert.equal(refusal([id, PUB, SIG.subarray(0, 63)]), "not a claim");
    assert.equal(refusal([id, PUB, Buffer.concat([SIG, Buffer.alloc(1)])]), "not a claim");
    assert.equal(refusal([id, PUB]), "not a claim");
    assert.equal(refusal("junk"), "not a claim");
    assert.throws(() => syncClaimFor(SEALED, other.getPublicKey(), SIG), /not this message's: distro key/);
    assert.throws(() => syncClaimFor(SEALED, PUB, Buffer.alloc(64)), /not this message's: signature invalid/);
    assert.throws(() => buildSealedUpload(SEALED, STAMP, [Buffer.alloc(16), PUB, SIG], V.timebase), /not this message's: id/);
    assert.throws(() => buildSealedUpload(SEALED, STAMP.subarray(1), null, V.timebase), /32 bytes/, "a stamp is 32 bytes");
    assert.throws(() => buildSealedUpload(SEALED.subarray(0, 16), STAMP, null, V.timebase), /longer than 16 bytes/);
});


// ── 2. The page (app.js) ──────────────────────────────────────────────────

const R = "0123456789abcdef0123456789abcdef";
const CHANNEL = { channelName: "public.sync", channelHash: "cd".repeat(16) };
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/** LXMF's terms at the RFed node, as its lxmf.propagation announce gives
 *  them (lib/rfed.js readPropagationTerms): a Distro Sync is stamped at
 *  16 less 8 (RFed.md §5.5, propagationAsks). */
const TERMS = { cost: 16, flexibility: 8, limit: 1_000_000 };

const METHODS = [
    "async _sendDistroSentCopy(recipientHex, title, content, sent = null)", "_sendDistroChannelSync(op, ch, atMs)",
    "_sealForDistroSync(packed, label)", "_oweDistro(entry)", "_rfedCarrier()",
    "async _sendDistroOutbox(link, trigger)", "_distroAttemptOpen(entry, link)", "_unprovedSince(entry, comingUp)",
    "async _uploadOwed(link, entry, comingUp = null)", "_stillOwed(entry)", "_dropMembershipOwedToOtherDistros()",
    "_distroOwedOutcome(entry, how, error, goesNow = false)", "_distroOwedNeverLeft(entry, error)",
    "async _buildDistroSync(entry, distroKey)", "_distroSealed(entry, distroKey)", "_askRfedPropagationAnnounce(why)",
    "_uploadForDistro(link, syncData, entry)", "_onDistroSyncRefused(entry, read)",
    "_rfedRefusalClosesLink(read, what)", "_closeRefusedRfedLink(key, what)",
];

/**
 * A stand-in rfed.link as _uploadForDistro uses it (lib/rns/link.js): a
 * request goes with sendRequestPacked(path, data, opts), which returns its
 * 16-byte id and, for a request that fits one packet, tells
 * `opts.onDelivered` at once (the node holds it at the send); its answer
 * comes by responseFor(id), settled by the test (`answer`, `fail`). Every
 * request lands in `requests`.
 */
function rfedLink(requests) {
    let n = 0;
    const link = {
        status: Link.ACTIVE,
        closes: 0,
        close() { link.status = Link.CLOSED; link.closes++; },
        sendRequestPacked(path, data, opts = {}) {
            if (link.status === Link.CLOSED) throw new Error("the link is closed");
            const requestId = Cryptography.fullHash(Buffer.concat([Buffer.from(path), Buffer.from(data), Buffer.from([++n])])).subarray(0, 16);
            const request = { link, path, data: Buffer.from(data), opts, requestId };
            request.response = new Promise((resolve, reject) => { request.answer = resolve; request.fail = reject; });
            request.response.catch(() => {});
            requests.push(request);
            // RNS/Link.py request(): one packet when the whole request fits the MDU (about 28 bytes more than its data).
            if (data.length + 28 <= Link.MDU) opts.onDelivered?.();
            else request.delivered = () => opts.onDelivered?.();
            return requestId;
        },
        responseFor(requestId) {
            const request = requests.find((r) => r.link === link && r.requestId.equals(requestId));
            return request ? request.response : Promise.reject(new Error("no request pending on this link"));
        },
    };
    return link;
}

/**
 * A device holding `distro`, with the shipped outbox, sealing and Distro
 * Sync. The configured RFed is `rfed` (its identity hash), LXMF's terms
 * there are `terms` (null: not heard yet; `stored`, a function of `rfed`,
 * what an earlier page kept of them), and the propagation node is the one
 * connect() resolves: `override`, or the hash derived from the RFed. The
 * stamp is a stand-in (each one different) that records what it was made
 * over and at what worth; everything else is the page's.
 */
function device({ distro = Identity.create(), override = "", rfed = Cryptography.getRandomHash().subarray(0, 16).toString("hex"),
    seal = sealForSync, stamps = "auto", terms = TERMS, stored = null } = {}) {
    const storage = memoryStorage();
    if (stored) storage.sSet("rfedLxmfTerms", stored(rfed));
    const derived = Destination.hash({ hash: hex(rfed) }, "lxmf", "propagation").toString("hex");
    const logged = [];
    const log = { log() {}, warn: (...a) => logged.push(["warn", a.join(" ")]), error: (...a) => logged.push(["error", a.join(" ")]) };
    const events = [];
    const Harness = {
        event: (kind, detail) => events.push({ kind, detail }),
        error: (where, e) => events.push({ kind: "error", detail: { where, message: e?.message ?? String(e) } }),
    };
    const DistroManager = {};
    const hold = (identity) => Object.assign(DistroManager, identity
        ? { has: true, identity, lxmfDeliveryHash: lxmfHash(identity).toString("hex"), pubKey: identity.getPublicKey().toString("hex") }
        : { has: false, identity: null, lxmfDeliveryHash: null, pubKey: null });
    hold(distro);
    const requests = [];     // every request on every rfed.link, oldest first
    const minedOver = [];    // what each stamp was made over, and at what worth
    const pathRequests = []; // what the network was asked for
    const registrations = [];
    const me = Identity.create();
    const env = {
        Buffer, Identity, Destination, Cryptography, MsgPack, LXMessage, LXMF, Harness, console: log, DistroManager, Rfed,
        Link: { MDU: Link.MDU, ACTIVE: Link.ACTIVE },
        DistroOutboxStore: new DistroOutbox({ get: storage.sGet, set: storage.sSet }), sentCopyEntryId, channelSyncEntryId,
        channelSyncFields, ownLxmfDestinationHash: () => lxmfHash(me).toString("hex"),
        sealForSync: seal, sGet: storage.sGet, rfedRequestTimeoutMs: () => 10_000,
    };
    let n = 0;
    const self = {
        ...withoutBackup(),
        ownHash: lxmfHash(me).toString("hex"),
        _cfg: { rfedNodeHash: rfed, lxmfPropagationOverride: override, propagationNodeHash: override || derived },
        _rns: { transport: { requestPath: (hash) => pathRequests.push(String(hash)) } },
        _rfedLinks: new Map(), _rfedReopenArmed: new Set(), _rfedLxmfTerms: terms,
        _distroOutboxInFlight: new Map(), _propComingUps: 0, _distroUnproved: new UnprovedUploads(),
        _pendingPacketHashes: new Map(), _distroUploads: new DistroUploads({ log: { error() {}, warn() {} } }),
        _computePropagationStamp: async (material, target) => {
            minedOver.push({ material: Buffer.from(material), target });
            return stamps === "auto" ? Buffer.alloc(32, ++n) : stamps(material, target);
        },
        _registerDistro: () => { registrations.push(DistroManager.lxmfDeliveryHash); return Promise.resolve(true); },
    };
    install(self, env, METHODS);
    /** rfed.link comes up (the node accepted the hello on a new link): what is owed goes on it, as _runAfterHello sends it. */
    const hello = async () => {
        const link = rfedLink(requests);
        self._rfedLinks.set("link", link);
        await self._sendDistroOutbox(link, "hello");
        await tick();
        return link;
    };
    /** The link `link` closes: the page lets go of it, as its "close" listener does (_ensureRfedLink). */
    const closed = (link) => {
        link.status = Link.CLOSED;
        if (self._rfedLinks.get("link") === link) self._rfedLinks.delete("link");
        self._distroUploads.cut("rfed.link closed before the node answered it", link);
    };
    return {
        self, env, storage, distro, hold, requests, minedOver, pathRequests, registrations, logged, events, hello, closed, derived, rfed,
        owed: () => env.DistroOutboxStore.list(),
        errors: () => logged.filter(([level]) => level === "error").map(([, line]) => line),
        sendCopy: async (content = "hello from the web") => { await self._sendDistroSentCopy(R, "", content); await tick(); },
        join: async (at = 1_790_000_000_000) => { self._sendDistroChannelSync("join", CHANNEL, at); await tick(); },
    };
}

/** A /distro/sync request as the RFed node reads it (RFed.md §5.5): one bin, the mark, the message for the distro, and the stamp over both. */
function readSync(request) {
    assert.equal(request.path, Rfed.PATH.DISTRO_SYNC, "/distro/sync");
    const value = Rfed.decode(request.data);
    assert.ok(value instanceof Uint8Array, "one bin, as lib/rfed.js distroSync packs it");
    const bytes = Buffer.from(value);
    return { mark: bytes.subarray(0, 16), sealed: bytes.subarray(16, -32), stamp: bytes.subarray(-32), material: bytes.subarray(0, -32) };
}

/** The Harness errors the page recorded: [where, message]. */
const harnessErrors = (d) => d.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]);

test("both kinds, the sent-copy and the membership message C, are sealed when they are owed, in the write that owes them and before anything is sent (James, 2026-10-10, Q1)", async () => {
    const d = device();
    await d.sendCopy();
    await d.join();
    assert.deepEqual(d.requests, [], "no rfed.link up: nothing sent yet");
    const stored = d.storage.sGet("distro_outbox_v1");
    assert.deepEqual(stored.map((e) => e.kind), ["sent", "channel"]);
    for (const entry of stored) {
        assert.equal(typeof entry.sealed, "string", `${entry.label}: sealed, in storage`);
        const sealed = Buffer.from(entry.sealed, "base64");
        const packed = Buffer.from(entry.packed, "base64");
        assert.ok(sealed.subarray(0, 16).equals(lxmfHash(d.distro)), "sealed for D");
        assert.ok(d.distro.decrypt(sealed.subarray(16)).equals(packed.subarray(16)), "the message packed when the user acted, encrypted to D");
        // Today's proof is made in the same write and kept until the stage that deletes today's protocol; version 3 does not read it (below).
        assert.equal(typeof entry.syncSig, "string", `${entry.label}: today's proof, kept with it`);
        assert.equal(d.distro.validate(Buffer.from(entry.syncSig, "base64"), syncSignedBytes(sealed.subarray(0, 16), syncTransientId(sealed))), true, "signed by D");
    }
    assert.equal(readChannelSync(Buffer.from(stored[1].packed, "base64").subarray(96)).sync.op, "join");
    assert.deepEqual(d.errors(), []);
});

test("each kind goes as Distro Sync on rfed.link: the mark, the bytes sealed when it was owed, and LXMF's stamp over both at the RFed node's cost less its flexibility; every send of it carries the same sealed bytes, never encrypted again, and only the stamp is new", async () => {
    for (const kind of ["sent", "channel"]) {
        const d = device();
        if (kind === "sent") await d.sendCopy(); else await d.join();
        const [entry] = d.owed();
        const link1 = await d.hello();
        assert.equal(d.requests.length, 1, `${kind}: sent on the link that came up`);
        const [request] = d.requests;
        assert.equal(request.link, link1);
        const first = readSync(request);
        assert.ok(first.mark.equals(Rfed.SYNC_MARK), "the mark rfed.distro.sync");
        assert.ok(first.sealed.equals(Buffer.from(entry.sealed, "base64")), `${kind}: the bytes sealed when it was owed`);
        assert.deepEqual(d.minedOver.map(({ material, target }) => [material.toString("hex"), target]), [[first.material.toString("hex"), 8]],
            `${kind}: one stamp, over the mark and the message, at what the node's lxmf.propagation asks (16) less its flexibility (8)`);
        assert.deepEqual([request.opts.responseWatch, request.opts.keepWhenLost, typeof request.opts.onDelivered], [false, true, "function"],
            "the upload's own §1 watch, and a lost packet decided by the page while the request waits for the node's answer");

        // No answer: still owed, and the next coming-up sends it again.
        request.fail(new Error("the request timed out"));
        await tick();
        assert.equal(d.owed().length, 1);
        assert.deepEqual(harnessErrors(d), [[kind === "sent" ? "distro-sent-copy" : "distro-channel-sync", "its request failed (the request timed out)"]],
            "no answer is a loss, and said");
        d.closed(link1);
        await d.hello();
        assert.equal(d.requests.length, 2, `${kind}: sent again at the next coming-up`);
        const second = readSync(d.requests[1]);
        assert.ok(second.sealed.equals(first.sealed), `${kind}: byte for byte the same sealed message, so the node holds it under the same id and the distro's devices get it once`);
        assert.ok(!second.stamp.equals(first.stamp), "a new stamp");
        d.requests[1].answer([true]);
        await tick();
        assert.deepEqual([d.owed(), d.errors()], [[], []], `${kind}: proved by the node's [true], owed no more`);
        assert.deepEqual(d.events.filter((e) => e.kind !== "error").map((e) => [e.kind, e.detail.how]),
            [[kind === "sent" ? "distro-sent-copy" : "distro-channel-sync-sent", "packet"]]);
    }
});

test("Distro Sync goes to the RFed node whatever node LXMF uses: an override changes neither where it goes nor its stamp, made at LXMF's terms at the RFed node; terms not heard yet, or kept for another node, are asked for and the message stays owed (replaces the client gate of DISTRO-SYNC-PROOF-DESIGN.md §5.4)", async () => {
    // Until RFed version 3 the proof went only to the configured RFed's own
    // propagation node (_distroSyncProofGoes), never with an override. Now
    // nothing of what is owed goes to the propagation node: rfed.link is the
    // RFed node's, and its LXMF terms are read from the RFed node's own
    // lxmf.propagation announce (app.js, the announce handler).
    const lxmd = Cryptography.getRandomHash().subarray(0, 16).toString("hex");
    const viaOverride = device({ override: lxmd });
    await viaOverride.sendCopy();
    await viaOverride.hello();
    assert.equal(viaOverride.requests.length, 1, "lxmfPropagationOverride: on rfed.link all the same");
    const sync = readSync(viaOverride.requests[0]);
    assert.ok(sync.sealed.equals(Buffer.from(viaOverride.owed()[0].sealed, "base64")), "the sealed bytes");
    assert.deepEqual(viaOverride.minedOver.map((m) => m.target), [8], "at the RFed node's terms");
    assert.deepEqual(viaOverride.pathRequests, []);

    // LXMF's terms at the RFed node not heard yet: nothing is sent, the network is asked for that announce, and the message waits for the next coming-up.
    const unheard = device({ terms: null });
    await unheard.sendCopy();
    await unheard.hello();
    assert.deepEqual([unheard.requests, unheard.minedOver], [[], []], "no stamp guessed, nothing sent");
    assert.deepEqual(unheard.pathRequests, [Rfed.propagationAddress(unheard.rfed)], "the RFed node's lxmf.propagation asked for");
    assert.equal(unheard.owed().length, 1, "still owed");
    assert.equal(unheard.self._distroUnproved.size, 1, "recorded, so the next coming-up sends it");
    assert.deepEqual(harnessErrors(unheard), [["distro-sent-copy", "LXMF's terms at the RFed node are not heard yet (its lxmf.propagation announce): the network is asked for it"]]);

    // What an earlier page kept of them serves for the node it was kept for, and for no other.
    const kept = device({ terms: null, stored: (rfed) => ({ node: rfed, cost: 12, flexibility: 2, limit: null }) });
    await kept.sendCopy();
    await kept.hello();
    assert.deepEqual([kept.requests.length, kept.minedOver.map((m) => m.target), kept.pathRequests], [1, [10], []], "kept for this node: 12 less 2");
    const elsewhere = device({ terms: null, stored: () => ({ node: "ef".repeat(16), cost: 12, flexibility: 2, limit: null }) });
    await elsewhere.sendCopy();
    await elsewhere.hello();
    assert.deepEqual([elsewhere.requests, elsewhere.pathRequests], [[], [Rfed.propagationAddress(elsewhere.rfed)]], "kept for another node: asked for again");
});

test("a sent-copy owed to a distro this device has since given up still goes, sealed for that distro", async () => {
    const d = device();
    const first = d.distro;
    await d.sendCopy();
    const [entry] = d.owed();
    d.hold(Identity.create());
    await d.hello();
    assert.equal(d.requests.length, 1);
    const sync = readSync(d.requests[0]);
    assert.ok(sync.sealed.subarray(0, 16).equals(lxmfHash(first)), "to the distro it was made for");
    assert.ok(first.decrypt(sync.sealed.subarray(16)).equals(Buffer.from(entry.packed, "base64").subarray(16)), "that distro's key opens it");
    d.requests[0].answer([true]);
    await tick();
    assert.deepEqual(d.owed(), []);
});

test("an entry owed before entries were sealed is encrypted to its distro at each send: every Distro Sync of it carries other bytes", async () => {
    const d = device();
    await d.sendCopy();
    const { sealed, syncSig, ...old } = d.owed()[0];
    assert.ok(sealed && syncSig);
    d.env.DistroOutboxStore.put(old);
    const link1 = await d.hello();
    const first = readSync(d.requests[0]);
    const packed = Buffer.from(old.packed, "base64");
    assert.ok(first.sealed.subarray(0, 16).equals(lxmfHash(d.distro)));
    assert.ok(d.distro.decrypt(first.sealed.subarray(16)).equals(packed.subarray(16)), "encrypted to D at the send");
    assert.deepEqual(d.errors(), [], "nothing to say: such an entry was made before entries were sealed");
    // Not taken, then the next coming-up: encrypted again.
    d.requests[0].answer([false, Rfed.REASON.FAILED]);
    await tick();
    d.closed(link1);
    await d.hello();
    const second = readSync(d.requests[1]);
    assert.ok(d.distro.decrypt(second.sealed.subarray(16)).equals(packed.subarray(16)));
    assert.ok(!second.sealed.equals(first.sealed), "encrypted anew, as before");
});

test("a message that cannot be sealed is said as an error, recorded as a Harness error a staging stage counts, owed all the same, and encrypted to the distro when it goes", async () => {
    const d = device({ seal: () => { throw new Error("the distro identity has no private key: a sync proof needs D's signature"); } });
    await d.sendCopy();
    const [entry] = d.owed();
    assert.equal("sealed" in entry || "syncSig" in entry, false, "owed without them");
    assert.equal(d.errors().length, 1);
    assert.match(d.errors()[0], /could not be sealed for Distro Sync \(the distro identity has no private key/);
    assert.deepEqual(harnessErrors(d), [["distro-sync-proof", "the distro identity has no private key: a sync proof needs D's signature"]],
        "exactly one, so a page that quietly stopped sealing is seen");
    await d.hello();
    const sync = readSync(d.requests[0]);
    assert.ok(d.distro.decrypt(sync.sealed.subarray(16)).equals(Buffer.from(entry.packed, "base64").subarray(16)), "encrypted to D at the send");
    d.requests[0].answer([true]);
    await tick();
    assert.deepEqual(d.owed(), []);
});

test("what is kept of today's distro sync proof is never read: a proof missing, not base64 or not the message's, or a row without the distro's key, and the sealed bytes go all the same, nothing said (the proof's third element went with RFed version 3)", async () => {
    // Until RFed version 3 a stored proof that was not the message's was
    // said and recorded, and the message went without it (review of
    // Retichat-js 7b69904). No proof is sent now, so none is checked.
    for (const [why, change] of [
        ["syncSig missing", (e) => { const { syncSig, ...rest } = e; return rest; }],
        ["syncSig not base64", (e) => ({ ...e, syncSig: "not base64!" })],
        ["syncSig not the message's", (e) => ({ ...e, syncSig: Buffer.alloc(64, 7).toString("base64") })],
        ["without the distro's key (the distro held is its own)", (e) => { const { distroKey, ...rest } = e; return rest; }],
    ]) {
        const d = device();
        await d.sendCopy();
        const entry = d.owed()[0];
        d.storage.sSet("distro_outbox_v1", [change(entry)]);
        assert.equal(d.owed().length, 1, `${why}: still owed`);
        await d.hello();
        assert.equal(d.requests.length, 1, `${why}: sent`);
        assert.ok(readSync(d.requests[0]).sealed.equals(Buffer.from(entry.sealed, "base64")), `${why}: the bytes sealed when it was owed`);
        assert.deepEqual([d.errors(), harnessErrors(d)], [[], []], `${why}: nothing to say`);
        d.requests[0].answer([true]);
        await tick();
        assert.deepEqual(d.owed(), [], `${why}: proved, owed no more`);
    }
});

test("a sealed message kept broken (not base64, or no longer than an address: a corrupted row) costs its bytes, never the message: said and recorded, it goes encrypted to the distro again from the message, and stays owed until proved; one kept without them goes the same way, unsaid (review of Retichat-js 7b69904)", async () => {
    for (const [why, change, said] of [
        ["sealed not base64", (e) => ({ ...e, sealed: "not base64!" }), true],
        ["sealed no longer than an address", (e) => ({ ...e, sealed: Buffer.from(e.sealed, "base64").subarray(0, 16).toString("base64") }), true],
        ["sealed missing (owed before entries were sealed)", (e) => { const { sealed, ...rest } = e; return rest; }, false],
    ]) {
        const d = device();
        await d.sendCopy();
        const entry = d.owed()[0];
        d.storage.sSet("distro_outbox_v1", [change(entry)]);
        assert.equal(d.owed().length, 1, `${why}: still owed`);
        await d.hello();
        assert.equal(d.requests.length, 1, `${why}: sent`);
        const sync = readSync(d.requests[0]);
        assert.ok(sync.sealed.subarray(0, 16).equals(lxmfHash(d.distro)), `${why}: for D`);
        assert.ok(d.distro.decrypt(sync.sealed.subarray(16)).equals(Buffer.from(entry.packed, "base64").subarray(16)), `${why}: the message, encrypted to D at the send`);
        if (said) {
            assert.equal(d.errors().length, 1, why);
            assert.match(d.errors()[0], /The sealed message kept with the sent-copy for 01234567 \(§17\.11\) is broken: it is encrypted to the distro again from the message/);
            assert.deepEqual(harnessErrors(d), [["distro-sync-proof", "the sealed message kept with the sent-copy for 01234567 (§17.11) is broken"]], `${why}: exactly one`);
        } else {
            assert.deepEqual([d.errors(), harnessErrors(d)], [[], []], `${why}: nothing to say`);
        }
        d.requests[0].answer([true]);
        await tick();
        assert.deepEqual(d.owed(), [], `${why}: proved, owed no more`);
    }
});

test("a Distro Sync whose stamp cannot be made is not sent: nothing goes, the failure is said and recorded, and the message stays owed for the next coming-up", async () => {
    const d = device({ stamps: () => null });
    await d.sendCopy();
    await d.hello();
    assert.deepEqual(d.requests, [], "no stampless Distro Sync: the node would refuse it");
    assert.equal(d.owed().length, 1);
    assert.deepEqual(harnessErrors(d), [["distro-sent-copy", "the stamper made no stamp"]]);
    assert.equal(d.self._distroUnproved.size, 1, "recorded, so the next coming-up sends it");
});

test("a Distro Sync the node does not take is a loss, still owed for the next coming-up, and its reason acted on: stamp_invalid asks for the node's lxmf.propagation announce, not_registered registers again under the distro held, no_identity and no_hello close rfed.link (RFed.md §3.1, §5.5)", async () => {
    const refused = async (reason, { giveUp = false } = {}) => {
        const d = device();
        await d.sendCopy();
        if (giveUp) d.hold(Identity.create());
        const link = await d.hello();
        d.requests[0].answer([false, reason]);
        await tick();
        assert.equal(d.owed().length, 1, `${reason}: still owed`);
        assert.equal(d.self._distroUnproved.size, 1, `${reason}: recorded, so the next coming-up sends it`);
        assert.deepEqual(harnessErrors(d), [["distro-sent-copy", `the node did not take it (refused: ${reason})`]], `${reason}: a loss, said`);
        return { d, link };
    };
    const stamp = await refused(Rfed.REASON.STAMP_INVALID);
    assert.deepEqual(stamp.d.pathRequests, [Rfed.propagationAddress(stamp.d.rfed)], "stamp_invalid: LXMF's cost at the node may have changed");
    assert.deepEqual([stamp.d.registrations, stamp.link.closes], [[], 0]);

    const unregistered = await refused(Rfed.REASON.NOT_REGISTERED);
    assert.deepEqual(unregistered.d.registrations, [lxmfHash(unregistered.d.distro).toString("hex")], "not_registered: this device registers again");
    assert.deepEqual([unregistered.d.pathRequests, unregistered.link.closes], [[], 0]);
    const givenUp = await refused(Rfed.REASON.NOT_REGISTERED, { giveUp: true });
    assert.deepEqual(givenUp.d.registrations, [], "a sent-copy owed to a distro given up registers nothing under the distro held now");

    for (const reason of [Rfed.REASON.NO_IDENTITY, Rfed.REASON.NO_HELLO]) {
        const closing = await refused(reason);
        assert.equal(closing.link.closes, 1, `${reason}: the link is closed, so the next one identifies and says hello`);
        assert.equal(closing.d.self._rfedReopenArmed.has("link"), false, "and nothing re-opens it on its close");
    }
    const other = await refused(Rfed.REASON.FAILED);
    assert.deepEqual([other.d.pathRequests, other.d.registrations, other.link.closes], [[], [], 0], "any other reason is said, and waits for the next coming-up");
});

test("the page's builder makes the Distro Sync data byte for byte from the stored sealed bytes: the mark, the golden vector's sealed message, the stamp over both, packed as one bin", async () => {
    const made = [];
    const self = {
        ...withoutBackup(),
        _cfg: { rfedNodeHash: "ab".repeat(16) }, _rfedLxmfTerms: TERMS, _rns: null,
        _computePropagationStamp: async (material, target) => { made.push([Buffer.from(material).toString("hex"), target]); return STAMP; },
    };
    install(self, { Buffer, Identity, Rfed, sGet: () => null, Harness: { error() { assert.fail("nothing to say"); } }, console: { log() {}, warn() {}, error() {} } },
        ["async _buildDistroSync(entry, distroKey)", "_distroSealed(entry, distroKey)", "_askRfedPropagationAnnounce(why)"]);
    const entry = { label: "the sent-copy for 01234567 (§17.11)", packed: hex(V.packed_hex).toString("base64"), sealed: SEALED.toString("base64") };
    const data = await self._buildDistroSync(entry, V.distro.public_key_hex);
    const marked = Buffer.concat([Buffer.from("rfed.distro.sync", "ascii"), SEALED]);
    assert.equal(data.toString("hex"), Buffer.concat([marked, STAMP]).toString("hex"), "mark | sealed | stamp");
    assert.deepEqual(made, [[marked.toString("hex"), 8]], "the stamp over the mark and the message, at 16 less 8");
    const packed = Rfed.distroSync(data);
    const head = readHead(packed, 0);
    assert.deepEqual([head.kind, head.end], ["bin", packed.length], "one bin and nothing after it");
    assert.ok(Buffer.from(head.raw).equals(data), "the data itself, not packed beforehand (CHECK_THESE_THINGS_FIRST §11)");
});

/** `n` as Python's msgpack.packb packs it: a positive fixint below 128, then uint 8 and uint 16 (lib/rns/msgpack.js packs 64 to 127 as uint 8). */
const packbUint = (n) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0xcc, n]) : Buffer.from([0xcd, n >> 8, n & 0xff]));

/** LXMF's propagation stamp workblock (LXStamper.stamp_workblock, 1000 rounds for a propagation stamp) over SHA-256(`material`). */
function propagationWorkblock(material) {
    const transient = sha256(material);
    const parts = [];
    for (let n = 0; n < 1000; n++) {
        const salt = sha256(Buffer.concat([transient, packbUint(n)]));
        parts.push(Buffer.from(hkdf(sha256, transient, salt, "", 256)));
    }
    return Buffer.concat(parts);
}

/** LXStamper.stamp_value: the leading zero bits of SHA-256(workblock | stamp). */
function stampValue(workblock, stamp) {
    const hash = sha256(Buffer.concat([workblock, stamp]));
    let bits = 0;
    for (const byte of hash) {
        if (byte === 0) { bits += 8; continue; }
        bits += Math.clz32(byte) - 24;
        break;
    }
    return bits;
}

test("the page's Distro Sync stamp is LXMF's propagation stamp over the mark and the message, worth what the RFed node asks: what a node of the standard validates (LXStamper.validate_pn_stamp)", async () => {
    const self = { ...withoutBackup(), _cfg: { rfedNodeHash: "ab".repeat(16) }, _rfedLxmfTerms: { cost: 6, flexibility: 2, limit: null }, _rns: null };
    install(self, { Buffer, Identity, Rfed, sGet: () => null, crypto: globalThis.crypto, Harness: { error() {} }, console: { log() {}, warn() {}, error() {} } },
        ["async _buildDistroSync(entry, distroKey)", "_distroSealed(entry, distroKey)", "_askRfedPropagationAnnounce(why)",
            "async _computePropagationStamp(lxmfData, target = null)"]);
    self._propagationStampTarget = () => assert.fail("a Distro Sync names its worth: never the propagation node's");
    const entry = { label: "the sent-copy for 01234567 (§17.11)", packed: hex(V.packed_hex).toString("base64"), sealed: SEALED.toString("base64") };
    const data = await self._buildDistroSync(entry, V.distro.public_key_hex);
    const material = data.subarray(0, -32);
    assert.ok(material.equals(Buffer.concat([Rfed.SYNC_MARK, SEALED])));
    const worth = stampValue(propagationWorkblock(material), data.subarray(-32));
    assert.ok(worth >= 4, `worth ${worth}: at least the node's cost less its flexibility (6 less 2)`);
});
