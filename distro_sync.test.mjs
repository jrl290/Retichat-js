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
 *   1. lib/distro_sync.js (sealForSync, async) against the golden vector,
 *      LXMF-rust tests/distro_sync_vectors.json (copied as
 *      distro_sync_vectors.json, and checked against the original whenever
 *      ../LXMF-rust holds it): sealing, and every refusal. The identities
 *      are lib/reticulum's, the hashes lib/hashes.js's.
 *   2. The page (the shipped method bodies from app.js, test_app_source.mjs):
 *      both kinds sealed in the write that owes them, before anything is
 *      sent; every Distro Sync of an entry carrying the same sealed bytes,
 *      never encrypted again, stamped anew at the RFed node's own terms
 *      whatever node LXMF uses; a sent-copy owed to a distro given up still
 *      sealed for that distro; an entry owed before entries were sealed
 *      encrypted at each send; a message that cannot be sealed, and a sealed
 *      message kept broken (each said, and recorded as a "distro-sync-proof"
 *      Harness error, the message never lost); what an older page kept of
 *      the distro sync proof never read; a stamp that cannot be made, terms
 *      not heard yet, and a
 *      Distro Sync the node does not take, each acted on and the message
 *      still owed; the builder byte for byte, and its stamp valid as LXMF
 *      validates a propagation stamp. The messages are packed with lib/lxmf
 *      (packMessage), rfed.link is a stand-in of lib/reticulum's Link as
 *      _uploadForDistro uses it, and the stamp's check is worked out here
 *      with lib/reticulum's hkdf and sha256.
 *
 * Run: node --test distro_sync.test.mjs
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Identity, LinkState, LINK_MDU, ReticulumError } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { Emitter } from "./lib/reticulum/emitter.js";
import { hkdf, sha256 } from "./lib/reticulum/crypto.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressOf, destinationHash, sha256 as sha256Now } from "./lib/hashes.js";
import { Field, packMessage, StampMaker, PROPAGATION_STAMP_ROUNDS } from "./lib/lxmf/index.js";
import { DISTRO_SENT_TYPE, reactionField } from "./lib/message_fields.js";
import { setSentHash } from "./lib/retichat_field.js";
import { readHead } from "./lib/msgpack_raw.js";
import { channelSyncFields, readChannelSync } from "./lib/channel_sync.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { DistroOutbox, UnprovedUploads, channelSyncEntryId, sentCopyEntryId } from "./lib/distro_outbox.js";
import { sealForSync } from "./lib/distro_sync.js";
import * as Rfed from "./lib/rfed.js";
import { install, memoryStorage, withoutBackup, until, events as signals, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();


const COPY = new URL("./distro_sync_vectors.json", import.meta.url);
const ORIGINAL = new URL("../LXMF-rust/tests/distro_sync_vectors.json", import.meta.url);
const V = JSON.parse(readFileSync(COPY, "utf8"));
const hex = (h) => Buffer.from(h, "hex");
/** An identity's lxmf.delivery address, as a Buffer. */
const lxmfHash = (identity) => Buffer.from(addressOf(identity.publicKey, "lxmf.delivery"));
/** What `identity` opens of `ciphertext` (lib/reticulum decrypt), as a Buffer, or null. */
const opened = async (identity, ciphertext) => {
    const got = await identity.decrypt(Uint8Array.from(ciphertext));
    return got ? Buffer.from(got.plaintext) : null;
};
const D = await Identity.fromPrivateKey(hex(V.distro.private_key_hex));
const SEALED = hex(V.sealed_hex);
const STAMP = hex(V.stamp_hex);
const PUB = hex(V.distro.public_key_hex);

// ── 1. The golden vector (lib/distro_sync.js) ─────────────────────────────

test("the vectors here are LXMF-rust's own: distro_sync_vectors.json is a byte-for-byte copy of LXMF-rust tests/distro_sync_vectors.json", { skip: existsSync(ORIGINAL) ? false : "../LXMF-rust/tests/distro_sync_vectors.json is not in this tree: the copy is checked by its own bytes alone" }, () => {
    assert.equal(readFileSync(COPY, "utf8"), readFileSync(ORIGINAL, "utf8"), "the copy is stale: copy LXMF-rust tests/distro_sync_vectors.json again");
});

test("the golden vector's distro D: its key, identity hash and lxmf.delivery hash", () => {
    assert.equal(toHex(D.publicKey), V.distro.public_key_hex);
    assert.equal(D.hashHex, V.distro.identity_hash_hex);
    assert.equal(lxmfHash(D).toString("hex"), V.distro.lxmf_delivery_hash_hex);
    assert.equal(hex(V.packed_hex).subarray(0, 16).toString("hex"), V.distro.lxmf_delivery_hash_hex, "packed to D");
    assert.equal(SEALED.subarray(0, 16).toString("hex"), V.distro.lxmf_delivery_hash_hex, "sealed for D");
});

test("sealForSync: D_hash | D.encrypt(packed[16..]), once", async () => {
    const packed = hex(V.packed_hex);
    const { sealed } = await sealForSync(D, packed);
    assert.ok(sealed.subarray(0, 16).equals(lxmfHash(D)), "sealed[0..16] == D_hash");
    assert.ok((await opened(D, sealed.subarray(16)))?.equals(packed.subarray(16)), "D opens it to the packed message");
    // The message inside is D's, signed by D: LXMF's signature still validates.
    const hashed = Buffer.concat([packed.subarray(0, 32), packed.subarray(96)]);
    assert.ok(await D.verify(Buffer.concat([hashed, sha256Now(hashed)]), packed.subarray(32, 96)));
    // Encryption is random: sealing again gives other bytes, so it is done once, when the message is owed.
    assert.ok(!(await sealForSync(D, packed)).sealed.equals(sealed));
});

test("sealForSync refuses, with nothing made: an identity without D's private key, a message not addressed to D, one too short to be LXMF", async () => {
    const packed = hex(V.packed_hex);
    await assert.rejects(sealForSync(await Identity.fromPublicKey(PUB), packed), /no private key/);
    await assert.rejects(sealForSync(null, packed), /no private key/);
    await assert.rejects(sealForSync(await Identity.create(), packed), /not addressed to the distro/);
    await assert.rejects(sealForSync(D, packed.subarray(0, 96)), /longer than 96 bytes/);
});


// ── 2. The page (app.js) ──────────────────────────────────────────────────

const R = "0123456789abcdef0123456789abcdef";
const CHANNEL = { channelName: "public.sync", channelHash: "cd".repeat(16) };

/** LXMF's terms at the RFed node, as its lxmf.propagation announce gives
 *  them (lib/rfed.js readPropagationTerms): a Distro Sync is stamped at
 *  16 less 8 (RFed.md §5.5, propagationAsks). */
const TERMS = { cost: 16, flexibility: 8, limit: 1_000_000 };

const METHODS = [
    "async _sendDistroSentCopy(recipientHex, title, content, sent = null)", "_sendDistroChannelSync(op, ch, atMs)",
    "async _oweDistroMessage({ fields, title = \"\", content = \"\", label, entry })",
    "async _sealForDistroSync(packed, label)", "_oweDistro(entry)", "_rfedCarrier()",
    "async _sendDistroOutbox(link, trigger)", "_distroAttemptOpen(entry, link)", "_unprovedSince(entry, comingUp)",
    "async _uploadOwed(link, entry, comingUp = null)", "_stillOwed(entry)", "_dropMembershipOwedToOtherDistros()",
    "_distroOwedOutcome(entry, how, error)", "_distroOwedNeverLeft(entry, error)",
    "async _buildDistroSync(entry, distroKey)", "_distroSealed(entry, distroKey)", "_askRfedPropagationAnnounce(why)",
    "_uploadForDistro(link, syncData, entry)", "_requestKeptWhenLost(link, path, data, options, heardLost)",
    "_onPacketsLost({ hashes = [], reason, unsent = [] })", "_onDistroSyncRefused(entry, read)",
    "_rfedRefusalClosesLink(read, what)", "_closeRefusedRfedLink(key, what)",
];

/**
 * A stand-in rfed.link as _uploadForDistro uses it (lib/reticulum's Link): a
 * request goes with request(path, data, options) and is given at once, in a
 * PendingRequest's shape (`sentAs`, `packetHash`, `response`, its
 * "delivered" event). One that fits a packet (its data and about 28 bytes
 * within the link MDU) is handed on as a packet, "delivered" in a later
 * microtask (the node holds it at the send); a longer one goes as a request
 * Resource, delivered when the test says (`delivered()`). Its answer comes
 * when the test settles it (`answer`, `fail`). `reportLost({ unsent })` is
 * the exchange's report that its packet was lost, as lib/reticulum's request
 * hears it: it fails at once (`lost`) unless it went with failOnLost false.
 * Every request lands in `requests`, with its data as it goes on the link
 * (`raw`, the packed value).
 */
let sentPackets = 0;

function rfedLink(requests) {
    const link = {
        state: LinkState.ACTIVE,
        closes: 0,
        close() { link.state = LinkState.CLOSED; link.closes++; },
        request(path, data = null, options = {}) {
            const request = Object.assign(new Emitter(), { link, path, data, options, raw: Buffer.from(msgpack.encode(data)), sentAs: null, listened: [] });
            // What the page listens to on it, each event named once per listener.
            request.on = (name, fn) => { request.listened.push(name); return Emitter.prototype.on.call(request, name, fn); };
            request.once = (name, fn) => {
                request.listened.push(name);
                const off = Emitter.prototype.on.call(request, name, (...args) => { off(); fn(...args); });
                return off;
            };
            request.response = new Promise((resolve, reject) => {
                request.answer = (value) => resolve({ data: value, raw: Buffer.from(msgpack.encode(value)), request });
                request.fail = reject;
            });
            request.response.catch(() => {});
            requests.push(request);
            if (link.state === LinkState.CLOSED) {
                request.fail(new ReticulumError("closed", "the link is closed; nothing was sent"));
                return request;
            }
            request.sentAs = request.raw.length + 28 <= LINK_MDU ? "packet" : "resource";
            if (request.sentAs === "packet") request.packetHash = sha256Now(Buffer.concat([request.raw, Buffer.from(String(++sentPackets))]));
            request.reportLost = ({ unsent = false } = {}) => {
                if (request.options.failOnLost === false) return;
                request.fail(Object.assign(new ReticulumError("lost", unsent ? "the request packet never left" : "the request packet was reported lost"), { unsent }));
            };
            request.delivered = () => request.emit("delivered", request);
            if (request.sentAs === "packet") queueMicrotask(request.delivered);
            return request;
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
async function device({ distro = null, override = "", rfed = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString("hex"),
    seal = sealForSync, stamps = "auto", terms = TERMS, stored = null } = {}) {
    distro ??= await Identity.create();
    const storage = memoryStorage();
    if (stored) storage.sSet("rfedLxmfTerms", stored(rfed));
    const derived = toHex(destinationHash("lxmf.propagation", fromHex(rfed)));
    const logged = [];
    const log = { log() {}, warn: (...a) => logged.push(["warn", a.join(" ")]), error: (...a) => logged.push(["error", a.join(" ")]) };
    const events = [];
    // What the page says of an upload's outcome, and its outbox's writes:
    // what a test waits on (`until`).
    const said = signals();
    const Harness = {
        event: (kind, detail) => { events.push({ kind, detail }); said.notify(); },
        error: (where, e) => { events.push({ kind: "error", detail: { where, message: e?.message ?? String(e) } }); said.notify(); },
    };
    const DistroManager = {};
    const hold = (identity) => Object.assign(DistroManager, identity
        ? { has: true, identity, lxmfDeliveryHash: lxmfHash(identity).toString("hex"), pubKey: toHex(identity.publicKey) }
        : { has: false, identity: null, lxmfDeliveryHash: null, pubKey: null });
    hold(distro);
    const requests = [];     // every request on every rfed.link, oldest first
    const minedOver = [];    // what each stamp was made over, and at what worth
    const pathRequests = []; // what the network was asked for
    const registrations = [];
    const me = await Identity.create();
    const env = {
        Buffer, Identity, Harness, console: log, DistroManager, Rfed, LinkState, msgpack,
        Field, DISTRO_SENT_TYPE, setSentHash, reactionField, packMessage, fromHex, toHex, sha256: sha256Now,
        DistroOutboxStore: new DistroOutbox({ get: storage.sGet, set: storage.sSet }), sentCopyEntryId, channelSyncEntryId,
        channelSyncFields, ownLxmfDestinationHash: () => lxmfHash(me).toString("hex"),
        sealForSync: seal, sGet: storage.sGet,
    };
    let n = 0;
    const self = {
        ...withoutBackup(),
        ownHash: lxmfHash(me).toString("hex"),
        _endpoint: {},
        _cfg: { rfedNodeHash: rfed, lxmfPropagationOverride: override, propagationNodeHash: override || derived },
        _requestPath: (hash) => pathRequests.push(String(hash)),
        _rfedLinks: new Map(), _rfedReopenArmed: new Set(), _rfedLxmfTerms: terms,
        _distroOutboxInFlight: new Map(), _propComingUps: 0, _distroUnproved: new UnprovedUploads(),
        _distroUploads: new DistroUploads({ log: { error() {}, warn() {} } }),
        _computePropagationStamp: async (material, target) => {
            minedOver.push({ material: Buffer.from(material), target });
            return stamps === "auto" ? Buffer.alloc(32, ++n) : stamps(material, target);
        },
        _registerDistro: () => { registrations.push(DistroManager.lxmfDeliveryHash); return Promise.resolve(true); },
        _heardOn() {},
        _lossWatch: new Map(),
    };
    install(self, env, METHODS);
    // A membership message is owed by a write the user's action starts and
    // does not wait for (_sendDistroChannelSync): kept here, so the test can.
    const owing = [];
    const oweMessage = self._oweDistroMessage;
    self._oweDistroMessage = (...args) => { const owed = oweMessage(...args); owing.push(owed); return owed; };
    /** rfed.link comes up (the node accepted the hello on a new link): what is owed goes on it, as _runAfterHello sends it. */
    const hello = async () => {
        const link = rfedLink(requests);
        self._rfedLinks.set("link", link);
        await self._sendDistroOutbox(link, "hello"); // each owed upload is handed to the link before it settles
        return link;
    };
    /** The exchange reports the packet of `request` lost (`unsent`: it never
     *  left): lib/reticulum's request hears it, and so does the page, from
     *  the exchange's "lost" (_followExchange: _onPacketsLost). */
    const lose = (request, { unsent = false } = {}) => {
        const hash = toHex(request.packetHash);
        request.reportLost({ unsent });
        self._onPacketsLost({ hashes: [hash], reason: "the exchange failed", unsent: unsent ? [hash] : [] });
    };
    /** The link `link` closes: the page lets go of it, as its "closed" listener does (_ensureRfedLink). */
    const closed = (link) => {
        link.state = LinkState.CLOSED;
        if (self._rfedLinks.get("link") === link) self._rfedLinks.delete("link");
        self._distroUploads.cut("rfed.link closed before the node answered it", link);
    };
    return {
        self, env, storage, distro, hold, requests, minedOver, pathRequests, registrations, logged, events, hello, closed, lose, derived, rfed,
        owed: () => env.DistroOutboxStore.list(),
        errors: () => logged.filter(([level]) => level === "error").map(([, line]) => line),
        sendCopy: async (content = "hello from the web") => { await self._sendDistroSentCopy(R, "", content); await Promise.allSettled(owing.splice(0)); },
        join: async (at = 1_790_000_000_000) => { self._sendDistroChannelSync("join", CHANNEL, at); await Promise.allSettled(owing.splice(0)); },
        /** Until `check()` holds, looked at each thing the page says (Harness) and each write of its storage. */
        until: (check, what) => until([storage.watch, said.watch], check, what),
    };
}

/** A /distro/sync request as the RFed node reads it (RFed.md §5.5): one bin, the mark, the message for the distro, and the stamp over both. */
function readSync(request) {
    assert.ok(request, "a Distro Sync was sent");
    assert.equal(request.path, Rfed.PATH.DISTRO_SYNC, "/distro/sync");
    const value = Rfed.decode(request.raw);
    assert.ok(value instanceof Uint8Array, "one bin, as lib/rfed.js distroSync packs it");
    const bytes = Buffer.from(value);
    return { mark: bytes.subarray(0, 16), sealed: bytes.subarray(16, -32), stamp: bytes.subarray(-32), material: bytes.subarray(0, -32) };
}

/** The Harness errors the page recorded: [where, message]. */
const harnessErrors = (d) => d.events.filter((e) => e.kind === "error").map((e) => [e.detail.where, e.detail.message]);

test("both kinds, the sent-copy and the membership message C, are sealed when they are owed, in the write that owes them and before anything is sent (James, 2026-10-10, Q1)", async () => {
    const d = await device();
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
        assert.ok((await opened(d.distro, sealed.subarray(16)))?.equals(packed.subarray(16)), "the message packed when the user acted, encrypted to D");
    }
    assert.equal(readChannelSync(Buffer.from(stored[1].packed, "base64").subarray(96)).sync.op, "join");
    assert.deepEqual(d.errors(), []);
});

test("each kind goes as Distro Sync on rfed.link: the mark, the bytes sealed when it was owed, and LXMF's stamp over both at the RFed node's cost less its flexibility; every send of it carries the same sealed bytes, never encrypted again, and only the stamp is new", async () => {
    for (const kind of ["sent", "channel"]) {
        const d = await device();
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
        assert.equal(request.options.watch, false, "the upload's own §1 watch (lib/distro_upload.js, from the request's \"delivered\"), not the link's");
        assert.deepEqual([...new Set(request.listened)], ["delivered"],
            "the page hears when the node holds it (the request's \"delivered\": the upload's §1 watch starts, and its packet is watched for a loss report, _requestKeptWhenLost)");

        // No answer: still owed, and the next coming-up sends it again.
        request.fail(new ReticulumError("timeout", "the request timed out"));
        await d.until(() => harnessErrors(d).length === 1, `${kind}: the failed request said`);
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
        await d.until(() => d.owed().length === 0 && d.events.some((e) => e.kind !== "error"), `${kind}: proved, and said`);
        assert.deepEqual([d.owed(), d.errors()], [[], []], `${kind}: proved by the node's [true], owed no more`);
        assert.deepEqual(d.events.filter((e) => e.kind !== "error").map((e) => [e.kind, e.detail.how]),
            [[kind === "sent" ? "distro-sent-copy" : "distro-channel-sync-sent", "packet"]]);
    }
});

test("a Distro Sync's request keeps waiting for the node's answer when the exchange reports its packet lost (lib/rns's keepWhenLost; lib/reticulum's failOnLost off), so a [true] that comes after the report can still prove the message", async () => {
    // Until the switch to lib/reticulum the request went with keepWhenLost:
    // a packet the exchange reported lost was decided by the page
    // (_onPacketsLost) while the request kept waiting for the node's
    // answer, since the node may have taken the batch before the exchange
    // failed, and its [true] then is the truth (_uploadOwed's onLateProof:
    // owed no more, not sent again). lib/reticulum's request does that with
    // failOnLost false (the page's _requestKeptWhenLost); with its default a
    // request whose packet is reported lost fails at once and a later answer
    // is dropped.
    for (const kind of ["sent", "channel"]) {
        const d = await device();
        if (kind === "sent") await d.sendCopy(); else await d.join();
        await d.hello();
        assert.equal(d.requests.length, 1, `${kind}: sent`);
        const [request] = d.requests;
        assert.equal(request.options.failOnLost, false, `${kind}: a lost packet decided by the page while the request waits for the node's answer`);
        // The exchange that carried its packet failed: the request hears it, and so does the page.
        d.lose(request);
        await d.until(() => harnessErrors(d).length === 1, `${kind}: the loss said`);
        assert.deepEqual(harnessErrors(d), [[kind === "sent" ? "distro-sent-copy" : "distro-channel-sync", "its packet was lost (the exchange failed)"]],
            `${kind}: decided by the page from the exchange's report, a loss, said`);
        assert.equal(d.owed().length, 1, `${kind}: still owed`);
        // The node had taken the batch before the exchange failed: its [true] comes after the report.
        request.answer([true]);
        await d.until(() => d.owed().length === 0 && d.events.some((e) => e.kind !== "error"), `${kind}: proved after the report, and said`);
        assert.deepEqual(d.owed(), [], `${kind}: the [true] after the report is the truth: owed no more`);
        assert.deepEqual(d.events.filter((e) => e.kind !== "error").map((e) => [e.kind, e.detail.how]),
            [[kind === "sent" ? "distro-sent-copy" : "distro-channel-sync-sent", "packet"]], `${kind}: and said proved`);
        d.closed(request.link);
        await d.hello();
        assert.equal(d.requests.length, 1, `${kind}: nothing goes again at the next coming-up`);
    }
});

test("Distro Sync goes to the RFed node whatever node LXMF uses: an override changes neither where it goes nor its stamp, made at LXMF's terms at the RFed node; terms not heard yet, or kept for another node, are asked for and the message stays owed (replaces the client gate of DISTRO-SYNC-PROOF-DESIGN.md §5.4)", async () => {
    // Until RFed version 3 the proof went only to the configured RFed's own
    // propagation node (_distroSyncProofGoes), never with an override. Now
    // nothing of what is owed goes to the propagation node: rfed.link is the
    // RFed node's, and its LXMF terms are read from the RFed node's own
    // lxmf.propagation announce (app.js, the announce handler).
    const lxmd = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString("hex");
    const viaOverride = await device({ override: lxmd });
    await viaOverride.sendCopy();
    await viaOverride.hello();
    assert.equal(viaOverride.requests.length, 1, "lxmfPropagationOverride: on rfed.link all the same");
    const sync = readSync(viaOverride.requests[0]);
    assert.ok(sync.sealed.equals(Buffer.from(viaOverride.owed()[0].sealed, "base64")), "the sealed bytes");
    assert.deepEqual(viaOverride.minedOver.map((m) => m.target), [8], "at the RFed node's terms");
    assert.deepEqual(viaOverride.pathRequests, []);

    // LXMF's terms at the RFed node not heard yet: nothing is sent, the network is asked for that announce, and the message waits for the next coming-up.
    const unheard = await device({ terms: null });
    await unheard.sendCopy();
    await unheard.hello();
    assert.deepEqual([unheard.requests, unheard.minedOver], [[], []], "no stamp guessed, nothing sent");
    assert.deepEqual(unheard.pathRequests, [Rfed.propagationAddress(unheard.rfed)], "the RFed node's lxmf.propagation asked for");
    assert.equal(unheard.owed().length, 1, "still owed");
    assert.equal(unheard.self._distroUnproved.size, 1, "recorded, so the next coming-up sends it");
    assert.deepEqual(harnessErrors(unheard), [["distro-sent-copy", "LXMF's terms at the RFed node are not heard yet (its lxmf.propagation announce): the network is asked for it"]]);

    // What an earlier page kept of them serves for the node it was kept for, and for no other.
    const kept = await device({ terms: null, stored: (rfed) => ({ node: rfed, cost: 12, flexibility: 2, limit: null }) });
    await kept.sendCopy();
    await kept.hello();
    assert.deepEqual([kept.requests.length, kept.minedOver.map((m) => m.target), kept.pathRequests], [1, [10], []], "kept for this node: 12 less 2");
    const elsewhere = await device({ terms: null, stored: () => ({ node: "ef".repeat(16), cost: 12, flexibility: 2, limit: null }) });
    await elsewhere.sendCopy();
    await elsewhere.hello();
    assert.deepEqual([elsewhere.requests, elsewhere.pathRequests], [[], [Rfed.propagationAddress(elsewhere.rfed)]], "kept for another node: asked for again");
});

test("a sent-copy owed to a distro this device has since given up still goes, sealed for that distro", async () => {
    const d = await device();
    const first = d.distro;
    await d.sendCopy();
    const [entry] = d.owed();
    d.hold(await Identity.create());
    await d.hello();
    assert.equal(d.requests.length, 1);
    const sync = readSync(d.requests[0]);
    assert.ok(sync.sealed.subarray(0, 16).equals(lxmfHash(first)), "to the distro it was made for");
    assert.ok((await opened(first, sync.sealed.subarray(16)))?.equals(Buffer.from(entry.packed, "base64").subarray(16)), "that distro's key opens it");
    d.requests[0].answer([true]);
    await d.until(() => d.owed().length === 0, "proved: owed no more");
    assert.deepEqual(d.owed(), []);
});

test("an entry owed before entries were sealed is encrypted to its distro at each send: every Distro Sync of it carries other bytes", async () => {
    const d = await device();
    await d.sendCopy();
    const { sealed, ...old } = d.owed()[0];
    assert.ok(sealed);
    d.env.DistroOutboxStore.put(old);
    const link1 = await d.hello();
    const first = readSync(d.requests[0]);
    const packed = Buffer.from(old.packed, "base64");
    assert.ok(first.sealed.subarray(0, 16).equals(lxmfHash(d.distro)));
    assert.ok((await opened(d.distro, first.sealed.subarray(16)))?.equals(packed.subarray(16)), "encrypted to D at the send");
    assert.deepEqual(d.errors(), [], "nothing to say: such an entry was made before entries were sealed");
    // Not taken, then the next coming-up: encrypted again.
    d.requests[0].answer([false, Rfed.REASON.FAILED]);
    await d.until(() => harnessErrors(d).length === 1, "the refusal said");
    d.closed(link1);
    await d.hello();
    const second = readSync(d.requests[1]);
    assert.ok((await opened(d.distro, second.sealed.subarray(16)))?.equals(packed.subarray(16)));
    assert.ok(!second.sealed.equals(first.sealed), "encrypted anew, as before");
});

test("a message that cannot be sealed is said as an error, recorded as a Harness error a staging stage counts, owed all the same, and encrypted to the distro when it goes", async () => {
    const d = await device({ seal: async () => { throw new Error("the distro identity has no private key"); } });
    await d.sendCopy();
    const [entry] = d.owed();
    assert.equal("sealed" in entry, false, "owed without it");
    assert.equal(d.errors().length, 1);
    assert.match(d.errors()[0], /could not be sealed for Distro Sync \(the distro identity has no private key/);
    assert.deepEqual(harnessErrors(d), [["distro-sync-proof", "the distro identity has no private key"]],
        "exactly one, so a page that quietly stopped sealing is seen");
    await d.hello();
    const sync = readSync(d.requests[0]);
    assert.ok((await opened(d.distro, sync.sealed.subarray(16)))?.equals(Buffer.from(entry.packed, "base64").subarray(16)), "encrypted to D at the send");
    d.requests[0].answer([true]);
    await d.until(() => d.owed().length === 0, "proved: owed no more");
    assert.deepEqual(d.owed(), []);
});

test("what an older page kept of the distro sync proof beside the sealed bytes (`syncSig`) is never read: one not base64 or not the message's, or a row without the distro's key, and the sealed bytes go all the same, nothing said (the proof went with RFed version 3)", async () => {
    // Until RFed version 3 a stored proof that was not the message's was
    // said and recorded, and the message went without it (review of
    // Retichat-js 7b69904). No proof is made or sent now, so none is
    // checked; a row an older page wrote may still carry one.
    for (const [why, change] of [
        ["syncSig not base64", (e) => ({ ...e, syncSig: "not base64!" })],
        ["syncSig not the message's", (e) => ({ ...e, syncSig: Buffer.alloc(64, 7).toString("base64") })],
        ["without the distro's key (the distro held is its own)", (e) => { const { distroKey, ...rest } = e; return rest; }],
    ]) {
        const d = await device();
        await d.sendCopy();
        const entry = d.owed()[0];
        d.storage.sSet("distro_outbox_v1", [change(entry)]);
        assert.equal(d.owed().length, 1, `${why}: still owed`);
        await d.hello();
        assert.equal(d.requests.length, 1, `${why}: sent`);
        assert.ok(readSync(d.requests[0]).sealed.equals(Buffer.from(entry.sealed, "base64")), `${why}: the bytes sealed when it was owed`);
        assert.deepEqual([d.errors(), harnessErrors(d)], [[], []], `${why}: nothing to say`);
        d.requests[0].answer([true]);
        await d.until(() => d.owed().length === 0, `${why}: proved, owed no more`);
        assert.deepEqual(d.owed(), [], `${why}: proved, owed no more`);
    }
});

test("a sealed message kept broken (not base64, or no longer than an address: a corrupted row) costs its bytes, never the message: said and recorded, it goes encrypted to the distro again from the message, and stays owed until proved; one kept without them goes the same way, unsaid (review of Retichat-js 7b69904)", async () => {
    for (const [why, change, said] of [
        ["sealed not base64", (e) => ({ ...e, sealed: "not base64!" }), true],
        ["sealed no longer than an address", (e) => ({ ...e, sealed: Buffer.from(e.sealed, "base64").subarray(0, 16).toString("base64") }), true],
        ["sealed missing (owed before entries were sealed)", (e) => { const { sealed, ...rest } = e; return rest; }, false],
    ]) {
        const d = await device();
        await d.sendCopy();
        const entry = d.owed()[0];
        d.storage.sSet("distro_outbox_v1", [change(entry)]);
        assert.equal(d.owed().length, 1, `${why}: still owed`);
        await d.hello();
        assert.equal(d.requests.length, 1, `${why}: sent`);
        const sync = readSync(d.requests[0]);
        assert.ok(sync.sealed.subarray(0, 16).equals(lxmfHash(d.distro)), `${why}: for D`);
        assert.ok((await opened(d.distro, sync.sealed.subarray(16)))?.equals(Buffer.from(entry.packed, "base64").subarray(16)), `${why}: the message, encrypted to D at the send`);
        if (said) {
            assert.equal(d.errors().length, 1, why);
            assert.match(d.errors()[0], /The sealed message kept with the sent-copy for 01234567 \(§17\.11\) is broken: it is encrypted to the distro again from the message/);
            assert.deepEqual(harnessErrors(d), [["distro-sync-proof", "the sealed message kept with the sent-copy for 01234567 (§17.11) is broken"]], `${why}: exactly one`);
        } else {
            assert.deepEqual([d.errors(), harnessErrors(d)], [[], []], `${why}: nothing to say`);
        }
        d.requests[0].answer([true]);
        await d.until(() => d.owed().length === 0, `${why}: proved, owed no more`);
        assert.deepEqual(d.owed(), [], `${why}: proved, owed no more`);
    }
});

test("a Distro Sync whose stamp cannot be made is not sent: nothing goes, the failure is said and recorded, and the message stays owed for the next coming-up", async () => {
    const d = await device({ stamps: () => null });
    await d.sendCopy();
    await d.hello();
    assert.deepEqual(d.requests, [], "no stampless Distro Sync: the node would refuse it");
    assert.equal(d.owed().length, 1);
    assert.deepEqual(harnessErrors(d), [["distro-sent-copy", "the stamper made no stamp"]]);
    assert.equal(d.self._distroUnproved.size, 1, "recorded, so the next coming-up sends it");
});

test("a Distro Sync the node does not take is a loss, still owed for the next coming-up, and its reason acted on: stamp_invalid asks for the node's lxmf.propagation announce, not_registered registers again under the distro held, no_identity and no_hello close rfed.link (RFed.md §3.1, §5.5)", async () => {
    const refused = async (reason, { giveUp = false } = {}) => {
        const d = await device();
        await d.sendCopy();
        if (giveUp) d.hold(await Identity.create());
        const link = await d.hello();
        d.requests[0].answer([false, reason]);
        await d.until(() => harnessErrors(d).length === 1, `${reason}: the refusal said`);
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
        _cfg: { rfedNodeHash: "ab".repeat(16) }, _rfedLxmfTerms: TERMS, _endpoint: null,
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

/** `n` as Python's msgpack.packb packs it: a positive fixint below 128, then uint 8 and uint 16. */
const packbUint = (n) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0xcc, n]) : Buffer.from([0xcd, n >> 8, n & 0xff]));

/** LXMF's propagation stamp workblock (LXStamper.stamp_workblock, 1000 rounds for a propagation stamp) over SHA-256(`material`),
 *  with lib/reticulum's HKDF-SHA256 (empty info) and SHA-256. */
async function propagationWorkblock(material) {
    const transient = await sha256(material);
    const parts = [];
    for (let n = 0; n < 1000; n++) {
        const salt = await sha256(Buffer.concat([transient, packbUint(n)]));
        parts.push(Buffer.from(await hkdf(transient, salt, 256)));
    }
    return Buffer.concat(parts);
}

/** LXStamper.stamp_value: the leading zero bits of SHA-256(workblock | stamp). */
async function stampValue(workblock, stamp) {
    const hash = await sha256(Buffer.concat([workblock, stamp]));
    let bits = 0;
    for (const byte of hash) {
        if (byte === 0) { bits += 8; continue; }
        bits += Math.clz32(byte) - 24;
        break;
    }
    return bits;
}

test("the page's Distro Sync stamp is LXMF's propagation stamp over the mark and the message, worth what the RFed node asks: what a node of the standard validates (LXStamper.validate_pn_stamp)", async () => {
    const self = { ...withoutBackup(), _cfg: { rfedNodeHash: "ab".repeat(16) }, _rfedLxmfTerms: { cost: 6, flexibility: 2, limit: null }, _endpoint: null };
    install(self, { Buffer, Identity, Rfed, sGet: () => null, StampMaker, PROPAGATION_STAMP_ROUNDS, sha256: sha256Now, Harness: { error() {} }, console: { log() {}, warn() {}, error() {} } },
        ["async _buildDistroSync(entry, distroKey)", "_distroSealed(entry, distroKey)", "_askRfedPropagationAnnounce(why)",
            "async _computePropagationStamp(material, target)"]);
    self._propagationStampTarget = () => assert.fail("a Distro Sync names its worth: never the propagation node's");
    const entry = { label: "the sent-copy for 01234567 (§17.11)", packed: hex(V.packed_hex).toString("base64"), sealed: SEALED.toString("base64") };
    const data = await self._buildDistroSync(entry, V.distro.public_key_hex);
    const material = data.subarray(0, -32);
    assert.ok(material.equals(Buffer.concat([Rfed.SYNC_MARK, SEALED])));
    const worth = await stampValue(await propagationWorkblock(material), data.subarray(-32));
    assert.ok(worth >= 4, `worth ${worth}: at least the node's cost less its flexibility (6 less 2)`);
});
