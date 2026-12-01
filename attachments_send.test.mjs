/**
 * SENDING ATTACHMENTS — the paperclip's files go as FIELD_FILE_ATTACHMENTS
 * [[name, bytes], ...] at their original size, by every path a DM takes:
 * direct (one Resource on the peer's delivery link), its propagated copy
 * (the same message and hash, uploaded to the node), and to a distro address
 * (propagated only). app.js hands each to lib/lxmf's client
 * (`send(message, { method })`), a stand-in here that keeps what it is given
 * and answers as the test says.
 *
 *   Limits, checked before anything is stored, with a message that says
 *   which (lib/attachment_limits.js): at most 5 attachments (iOS), LXMF's
 *   delivery limit of 1,000,000 B, and the per-sync limit the propagation
 *   node announces. A group takes none: group relays carry text only.
 *
 *   Progress: 0.10 + 0.90 x the Resource's fraction while SENDING, only up
 *   (LXMF/LXMessage.py __update_transfer_progress, LXMF-rust 4125139).
 *
 *   Location: a photo goes without where it was taken (James, 2026-10-05):
 *   each attachment is withoutLocation's (lib/photo_metadata.js) in
 *   RnsClient.sendMessage, before anything is kept, and the composer holds
 *   a picked file the same way. photo_metadata.test.mjs has the formats.
 *
 *   Outcome: a moving transfer is never failed by the 30 s send ceiling: the
 *   Resource's own end decides, and a silence of more than 5 s is a logged §1
 *   violation (DESIGN_PRINCIPLES §1, bulk transfers), which lib/reticulum's
 *   Resource asserts itself (Reticulum-post js/test behaviour.test.js).
 *   SendTransfers keeps no §1 watch of its own. The propagation fallback
 *   counts only time without transfer activity (app-links 07bea51 Timer P),
 *   so a photo still moving direct gets no second upload.
 *
 * Run: node --test attachments_send.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { Medium, addClient, introduce } from "./lxmf-tests/helpers.js";
import { Identity, ReticulumError } from "./lib/reticulum/index.js";
import { Emitter } from "./lib/reticulum/emitter.js";
import { decode, encode } from "./lib/reticulum/msgpack.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf, sha256 } from "./lib/hashes.js";
import { Field, DELIVERY_LIMIT_BYTES, packMessage, newNotificationTicket, withStamp } from "./lib/lxmf/index.js";
import { FIELD_FILE_ATTACHMENTS, FIELD_IMAGE, attachmentsFromFields, mimeForName, outgoingImage, setAttachmentFields } from "./lib/message_fields.js";
import * as DN from "./lib/display_name.js";
import { AttachmentStore, attachmentKey, memoryBackend } from "./lib/attachment_store.js";
import {
    MAX_ATTACHMENTS, NAME_FIELD_MAX, PROPAGATION_UPLOAD_OVERHEAD, attachmentRefusal, estimatePackedSize, formatSize,
} from "./lib/attachment_limits.js";
import { SendTransfers, transferProgress, propagationFailure, PROGRESS_START } from "./lib/send_progress.js";
import { readPropagationAppData } from "./lib/lxmf/index.js";
import { app, build, compile, constValue, install, memoryStorage, methodBody, failOnSilentThrows } from "./test_app_source.mjs";
import { withoutLocation } from "./lib/photo_metadata.js";
import { TAG, exifOf, gpsJpeg, numberOf, readTiff, sentinelsIn } from "./test_photos.mjs";

failOnSilentThrows();

const quiet = { log() {}, warn() {}, error() {} };
const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
const LIMIT = DELIVERY_LIMIT_BYTES;
const file = (name, n, fill = 1) => ({ name, bytes: Buffer.alloc(n, fill) });
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
/** Every sender a test made: what settle() waits on. */
const live = [];
/**
 * Waits until what a send set going has settled: no method of a sender's
 * send path still running (packing and signing run on WebCrypto), and its
 * storage and its client's sends unchanged for a few turns. A failure bound
 * only.
 */
async function settle() {
    const probe = () => live.map((s) => `${s.lxmf.sent.length}:${s.storageSize()}`).join("|");
    let last = probe();
    for (let i = 0, quiet = 0; quiet < 5; i++) {
        if (i > 5000) throw new Error("the send path never settled");
        await new Promise((resolve) => setTimeout(resolve, 1));
        const now = probe();
        quiet = now === last && !live.some((s) => s.busy()) ? quiet + 1 : 0;
        last = now;
    }
}

// ── limits ──────────────────────────────────────────────────────────────────

test("the limits: LXMF's delivery limit for every DM, the node's per-sync limit for its upload, 5 files", () => {
    assert.equal(LIMIT, 1_000_000);
    assert.equal(MAX_ATTACHMENTS, 5, "iOS PhotosPicker maxSelectionCount");
    assert.equal(attachmentRefusal({ count: 1, packedSize: 999_000, deliveryLimit: LIMIT }), null);
    assert.match(attachmentRefusal({ count: 1, packedSize: 1_000_001, deliveryLimit: LIMIT }),
        /would be 1\.00 MB\. An LXMF message can be at most 1\.00 MB, the most any recipient accepts/);
    assert.match(attachmentRefusal({ count: 6, packedSize: 10, deliveryLimit: LIMIT }), /At most 5 attachments/);
    // rfed's staging default: 10,240 KB per sync. A node configured lower:
    assert.equal(attachmentRefusal({ count: 1, packedSize: 900_000, deliveryLimit: LIMIT, perSyncKb: 10_240 }), null);
    assert.match(attachmentRefusal({ count: 1, packedSize: 300_000, deliveryLimit: LIMIT, perSyncKb: 256 }),
        /propagation node takes at most 256 KB at a time \(its announced limit\)/);
    assert.equal(attachmentRefusal({ count: 1, packedSize: 256_000 - PROPAGATION_UPLOAD_OVERHEAD, deliveryLimit: LIMIT, perSyncKb: 256 }), null,
        "exactly at the limit goes");
    assert.notEqual(attachmentRefusal({ count: 1, packedSize: 256_001 - PROPAGATION_UPLOAD_OVERHEAD, deliveryLimit: LIMIT, perSyncKb: 256 }), null);
    assert.equal(formatSize(999), "999 B");
    assert.equal(formatSize(256_000), "256 KB");
});

test("the composer's estimate never undercounts the message as _sendPacket packs it", async () => {
    const me = await Identity.create(), peer = await Identity.create();
    const attachments = [file("a.jpg", 400_000, 3), file("b.png", 300_000, 4)];
    const estimate = estimatePackedSize("caption", attachments);
    for (const name of [null, "x".repeat(64), "😀".repeat(64)]) {
        const fields = new Map([[Field.TICKET, "0123456789abcdef"]]);
        DN.applyToFields(fields, name === null ? DN.ABSENT : DN.nameState(name));
        setAttachmentFields(fields, attachments.map((a) => [a.name, a.bytes]));
        const { packed } = await packMessage({ source: me, destinationHash: fromHex(lxmfHash(peer)), sourceHash: fromHex(lxmfHash(me)),
            timestamp: Date.now() / 1000, content: "caption", fields });
        assert.ok(estimate >= packed.length, `${estimate} >= ${packed.length} (name ${name?.length ?? "none"})`);
        assert.ok(estimate - packed.length <= NAME_FIELD_MAX + 16, "and close: at most the name's room over");
    }
});

test("the propagation node's announced limits are read from its announce ([3] per-transfer, [4] per-sync)", () => {
    const parse = compile("_parsePropagationNodeLimits(appData)", { readPropagationAppData, Math })({});
    const announce = (t, s) => encode([false, 1_790_000_000, true, t, s, [16, 3, 18], new Map()]);
    assert.deepEqual(parse(announce(256, 10_240)), { perTransferKb: 256, perSyncKb: 10_240 });
    assert.deepEqual(parse(announce(256.5, 10240.7)), { perTransferKb: 256, perSyncKb: 10_240 }, "int() of each, as pn_announce_data_is_valid");
    for (const bad of [null, new Uint8Array(0), encode([false, 1, true, 256]), encode([false, 1, true, "x", 2, [1, 2, 3], new Map()]),
        encode([false, 1, true, 256, -1, [1, 2, 3], new Map()]), Uint8Array.of(0xc1)]) {
        assert.equal(parse(bad), null);
    }
    assert.match(methodBody("_onPropagationAnnounce(hash, announce)"), /const limits = this\._parsePropagationNodeLimits\(announce\.appData\);[\s\S]*?sSet\("propagationLimits", limits\)/);
});

// ── the send path ───────────────────────────────────────────────────────────

/**
 * lib/lxmf's client as app.js sends with it: every message it is given, how,
 * and its outgoing message, which the test answers. With `auto`, a direct
 * send stays unanswered and a propagated one is taken by the node at once.
 * Its outgoing message is done once it failed or was delivered, and heard no
 * more; cancel(why) stops one not yet handed to the link, which fails
 * "cancelled" and is never uploaded (lib/lxmf OutgoingMessage.cancel). No
 * recipient here asks a stamp, nor gave a ticket (LXMF_BEHAVIOUR.md §8.4),
 * so `ready` gives the message as it was given, a microtask after the send,
 * as lib/lxmf does, unless it failed first.
 */
function lxmfStandIn({ auto = true } = {}) {
    const sent = [];
    const client = {
        addressHex: null,
        ticketFor: () => null,
        costAskedBy: () => null,
        send(message, { method }) {
            const outgoing = new Emitter();
            outgoing.message = message;
            outgoing.state = "queued";
            outgoing.stampCost = null;
            outgoing.uploading = false;
            outgoing.done = false;
            let ready;
            outgoing.ready = new Promise((resolve, reject) => { ready = { resolve, reject }; });
            outgoing.ready.catch(() => {});
            queueMicrotask(() => ready.resolve(message));
            const emit = outgoing.emit.bind(outgoing);
            outgoing.emit = (event, ...args) => {
                if (outgoing.done) return;
                if (event === "failed") ready.reject(args[0]);
                if (event === "failed" || event === "delivered") outgoing.done = true;
                emit(event, ...args);
            };
            outgoing.cancel = (why) => {
                if (outgoing.done || outgoing.uploading) return false;
                outgoing.emit("failed", new ReticulumError("cancelled", why));
                return true;
            };
            const entry = { message, method, outgoing };
            entry.prove = () => outgoing.emit("delivered", "proof");
            entry.fail = (error = new Error("the delivery link closed")) => outgoing.emit("failed", error);
            entry.uploaded = () => { if (outgoing.done) return; outgoing.uploading = true; outgoing.emit("sent"); };
            entry.uploadFailed = (error) => { if (outgoing.done) return; outgoing.uploading = true; outgoing.emit("failed", error); };
            sent.push(entry);
            if (auto && method === "propagated") queueMicrotask(entry.uploaded);
            return outgoing;
        },
    };
    return { client, sent };
}

/** A web client's DM send path over the real stores and attachment store. */
async function sender({ backend = memoryBackend({ persistent: true }), perSyncKb = null, initialized = true, strip = withoutLocation, auto = true } = {}) {
    // The store first: a backend that rejects is handled before anything awaits.
    const Attachments = new AttachmentStore(backend, { warn() {} });
    const me = await Identity.create();
    const storage = memoryStorage();
    const MsgStore = build("MsgStore", { sGet: storage.sGet, sSet: storage.sSet, Harness: { recordInbound() {} }, Date });
    const contacts = new Map();
    const timers = [];
    const lxmf = lxmfStandIn({ auto });
    const env = {
        MsgStore, Attachments, attachmentKey, Buffer, sha256, toHex, fromHex, Field, packMessage, withStamp, newNotificationTicket, DELIVERY_LIMIT_BYTES,
        FIELD_FILE_ATTACHMENTS, FIELD_IMAGE, outgoingImage, setAttachmentFields, mimeForName, formatSize, attachmentRefusal, estimatePackedSize, propagationFailure, console: quiet,
        withoutLocation: strip, IdMgr: { id: me },
        applyDisplayName: DN.applyToFields, crypto: globalThis.crypto, Harness: { error() {} },
        ContactStore: { allow() {}, touch() {}, setReachable() {}, propagationDelay: (h) => (contacts.get(h)?.isDistro ? 0 : 5), getAll: () => [...contacts.values()] },
        GroupStore: { getAll: () => [] }, GroupMsgStore: { get: () => [] }, ChannelStore: { getAll: () => [] }, ChannelMsgStore: { get: () => [] },
        setTimeout: (f, ms) => { timers.push({ f, ms }); return timers.length; }, clearTimeout() {},
        sGet: () => null,
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
    };
    const self = {
        ownHash: lxmfHash(me),
        _initialized: initialized, _onMsg: [], _onSendProgress: [], _onAttachmentState: [],
        _pendingTickets: new Map(), _pendingTimeouts: new Map(),
        _liveSends: new Set(), // the sends this session made (LXMF_BEHAVIOUR.md §11.1)
        _sendTransfers: new SendTransfers(),
        _propagationCopies: new Map(), // the copies being made ready, which a direct proof cancels
        _stampingSends: new Map(), // the DMs whose stamp lib/lxmf is making (§8.4)
        _cfg: { propagationNodeHash: "b".repeat(32), propagationLimits: perSyncKb === null ? null : { perTransferKb: 256, perSyncKb } },
        _lxmf: lxmf.client,
        _exchangeIsDown: () => false,
        _decideMessageName: () => DN.ABSENT, _recordNameDelivered() {},
        sendingIdentity: () => ({ identity: me, hash: lxmfHash(me), isDistro: false }),
        _sendDistroSentCopy: async () => {},
        _rememberLxmfKey: async () => {},
        _dmPacketLost() {},
    };
    install(self, env, [
        "sendMessage(contact, content, attachments = [])", "async _dispatchMessage(contact, outMsg)",
        "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "async _propagateMessage(contact, outMsg)", "_signerFor(srcHash)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
        "_propagationFailed(contactHash, msgId, why)",
        "_keepAttachments(store, convHash, record, found, fieldsUnreadable = null)",
        "attachmentRefusal(contact, content, attachments)", "_propagationLimits()",
        "_attachmentFieldNow(record)", "async _attachmentField(record)",
        "_followTransfer(outgoing, convHash, msgId, leg)",
        "_followStamp(outgoing, contactHash, messageId)",
        "_dispatchQueued()",
    ]);
    // The send path's own work, so that settle() waits for it.
    const work = new Set();
    for (const name of ["_dispatchMessage", "_sendPacket", "_propagateMessage", "_packDM", "_attachmentField", "_dispatchQueued"]) {
        const f = self[name];
        self[name] = function (...args) {
            const result = f.apply(this, args);
            if (result && typeof result.then === "function") {
                work.add(result);
                const done = () => work.delete(result);
                result.then(done, done);
            }
            return result;
        };
    }
    const direct = () => lxmf.sent.filter((x) => x.method !== "propagated");
    const copies = () => lxmf.sent.filter((x) => x.method === "propagated");
    const made = { me, MsgStore, Attachments, backend, contacts, timers, lxmf, direct, copies, self,
        busy: () => work.size > 0, storageSize: () => [...storage.data.values()].reduce((n, v) => n + v.length, 0) };
    live.push(made);
    return made;
}

const contactOf = (identity, extra = {}) => ({ destHash: lxmfHash(identity), publicKey: toHex(identity.publicKey), isDistro: false, ...extra });
const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));

test("a DM with attachments goes direct as one Resource: the photo as 0x06 [type, bytes], the rest as 0x05 [[name, bytes], ...], at original size", async () => {
    const s = await sender();
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    const photo = file("IMG_0001.jpg", 600_000, 7);
    const doc = file("notes.pdf", 1000, 8);
    const rec = s.self.sendMessage(c, "", [photo, doc]);
    assert.equal(rec.status, "sending");
    assert.equal(rec.content, "", "captionless");
    assert.deepEqual(rec.attachments.map(({ name, mime, size, field }) => ({ name, mime, size, field })), [
        { name: "IMG_0001.jpg", mime: "image/jpeg", size: 600_000, field: 6 },
        { name: "notes.pdf", mime: "application/pdf", size: 1000, field: 5 },
    ], "each kept with the field it leaves in");
    await settle();
    const [sent] = s.direct();
    assert.equal(sent.method, "direct");
    assert.equal(sent.message.representation, "resource", "one Resource");
    const fields = sent.message.fields;
    assert.deepEqual([...fields.keys()].filter((k) => k === 5 || k === 6), [5, 6]);
    const field = fields.get(FIELD_FILE_ATTACHMENTS);
    assert.deepEqual(field.map(([n, b]) => [n, Buffer.from(b).length]), [["notes.pdf", 1000]]);
    const image = fields.get(FIELD_IMAGE);
    assert.equal(image[0], "jpg", "MeshChat and Sideband's form: the extension, no image/");
    assert.ok(same(image[1], photo.bytes), "the bytes as picked: nothing downscaled");
    assert.equal(s.MsgStore.get(c.destHash)[0].attachments[0].stored, "persisted", "kept for the bubble");
});

test("an attachment's MIME type is ours, from its name: never the browser's guess or a caller's", async () => {
    // A picked .html is text/html to the browser; as an object URL opened in
    // a tab it would run as this page (review of adee619).
    const s = await sender();
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [
        { name: "page.html", bytes: Buffer.alloc(10), mime: "text/html" },
        { name: "pic.svg", bytes: Buffer.alloc(10), mime: "image/svg+xml" },
        { name: "IMG_1.jpg", bytes: Buffer.alloc(10), mime: "text/html" },
    ]);
    assert.deepEqual(rec.attachments.map((a) => a.mime), ["application/octet-stream", "application/octet-stream", "image/jpeg"]);

    const pending = new Map();
    const app = { state: { activeHash: null }, _pendingAttachments: pending, _renderComposerTray() {}, _composerNotice() {} };
    install(app, {
        DELIVERY_LIMIT_BYTES, MAX_ATTACHMENTS, formatSize, ContactStore: { get: () => null }, RnsClient: { attachmentRefusal: () => null },
        document: { getElementById: () => null }, withoutLocation,
    }, ["async _addAttachments(chatId, files)"]);
    const picked = { name: "page.html", size: 4, type: "text/html", arrayBuffer: async () => new Uint8Array([1, 2, 3, 4]).buffer };
    await app._addAttachments("d".repeat(32), [picked]);
    const [entry] = pending.get("d".repeat(32));
    assert.deepEqual(Object.keys(entry).sort(), ["bytes", "name"], "the file's own type is not carried");
    assert.deepEqual([...entry.bytes], [1, 2, 3, 4]);
    await settle();
});

test("a picked photo is held as it will leave, without where it was taken; one that cannot be made safe is not held, with why", async () => {
    const chat = "d".repeat(32);
    const picker = (strip) => {
        const self = { state: { activeHash: chat }, _pendingAttachments: new Map(), notices: [], _renderComposerTray() {} };
        self._composerNotice = (text) => self.notices.push(text);
        return install(self, {
            DELIVERY_LIMIT_BYTES, MAX_ATTACHMENTS, formatSize, ContactStore: { get: () => null }, RnsClient: { attachmentRefusal: () => null },
            document: { getElementById: () => null }, withoutLocation: strip,
        }, ["async _addAttachments(chatId, files)"]);
    };
    const photo = gpsJpeg();
    const picked = { name: "IMG_0004.jpg", size: photo.length, arrayBuffer: async () => Uint8Array.from(photo).buffer };

    const p = picker(withoutLocation);
    await p._addAttachments(chat, [picked]);
    const [held] = p._pendingAttachments.get(chat);
    assert.ok(same(held.bytes, withoutLocation(photo)), "held as it will leave: the tray and the limits are of what goes");
    assert.deepEqual(sentinelsIn(held.bytes), []);
    assert.deepEqual(p.notices, [""]);

    const refusing = picker(() => null);
    await refusing._addAttachments(chat, [picked]);
    assert.equal(refusing._pendingAttachments.has(chat), false, "not held");
    assert.deepEqual(refusing.notices, ["IMG_0004.jpg: where it was taken could not be removed from it, so it is not sent."]);
});

test("a photo leaves without where it was taken: the packed field, the bubble's copy, a queued send and the propagated copy carry withoutLocation's bytes", async () => {
    // James, 2026-10-05: no photo leaves with GPS location, whatever its
    // format (photo_metadata.test.mjs has the formats).
    const s = await sender();
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    const photo = { name: "IMG_0002.jpg", bytes: gpsJpeg() };
    const doc = file("notes.pdf", 1000, 8);
    assert.notDeepEqual(sentinelsIn(photo.bytes), [], "as picked, it says where it was taken");
    const cleaned = Buffer.from(withoutLocation(photo.bytes));
    assert.ok(cleaned.length < photo.bytes.length);

    const rec = s.self.sendMessage(c, "", [photo, doc]);
    await settle();
    const [sent] = s.direct();
    const field = sent.message.fields.get(FIELD_FILE_ATTACHMENTS);
    const left = Buffer.from(sent.message.fields.get(FIELD_IMAGE)[1]);
    assert.ok(left.equals(cleaned), "the photo that leaves is withoutLocation's");
    assert.deepEqual(sentinelsIn(left), [], "no GPS, XMP or IPTC in it");
    assert.equal(numberOf(readTiff(exifOf(left)).ifd0.get(TAG.Orientation), true), 6, "and it is upright, as picked");
    assert.ok(same(field[0][1], doc.bytes), "a file that is no photo goes as picked");
    assert.deepEqual(rec.attachments.map(({ size, sha256 }) => ({ size, sha256 })), [
        { size: cleaned.length, sha256: sha(cleaned) },
        { size: 1000, sha256: sha(doc.bytes) },
    ], "the bubble's record is of the bytes that left");
    assert.ok(same(await s.Attachments.get(rec.attachments[0].key), cleaned), "the store holds them");
    await s.self._propagateMessage(c, s.MsgStore.get(c.destHash)[0]);
    assert.ok(same(s.copies()[0].message.packed, sent.message.packed), "the propagated copy is the same message");

    // Sent before initialization: queued with the same bytes, sent from them.
    const q = await sender({ initialized: false });
    q.contacts.set(c.destHash, c);
    const queued = q.self.sendMessage(c, "", [photo]);
    assert.equal(queued.status, "queued");
    await settle();
    assert.ok(same(await q.Attachments.get(queued.attachments[0].key), cleaned), "a queued send keeps the cleaned bytes");
});

test("a photo withoutLocation cannot make safe is refused before anything is stored, with why", async () => {
    const s = await sender({ strip: () => null });
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    assert.throws(() => s.self.sendMessage(c, "look", [{ name: "IMG_0003.jpg", bytes: gpsJpeg() }]),
        /^Error: IMG_0003\.jpg: where it was taken could not be removed from it, so it is not sent\.$/);
    assert.deepEqual(s.MsgStore.get(c.destHash), [], "nothing stored");
    await settle();
    assert.equal(s.lxmf.sent.length, 0, "nothing sent");
});

test("every attachment passes withoutLocation in RnsClient.sendMessage, before its limits and before anything is kept; a picked file as it is read", () => {
    const body = methodBody("sendMessage(contact, content, attachments = [])");
    const at = body.indexOf("const bytes = withoutLocation(a.bytes);");
    assert.ok(at > 0, "each attachment's bytes are withoutLocation's");
    assert.match(body, /if \(attachments\.length\) attachments = attachments\.map\(\(a\) => \{\s*const bytes = withoutLocation\(a\.bytes\);\s*if \(!bytes\) throw new Error\(/);
    assert.ok(at < body.indexOf("this.attachmentRefusal("), "before the limits");
    for (const keep of ["MsgStore.add(", "this._keepAttachments("]) assert.ok(at < body.indexOf(keep), `before ${keep}`);
    assert.match(app, /^import \{ withoutLocation \} from "\.\/lib\/photo_metadata\.js";$/m);
    // Every outgoing attachment field is built from the store (_attachmentFieldNow,
    // _attachmentField) and written by setAttachmentFields in _packDM, and the
    // one place an outgoing message's attachments are kept is this method's.
    assert.equal((app.match(/_keepAttachments\(MsgStore, contact\.destHash,/g) || []).length, 1);
    assert.deepEqual(app.match(/setAttachmentFields\([^;]*;/g), ["setAttachmentFields(fields, attachments);"], "_packDM, the one place");
    assert.equal((app.match(/attachments: this\._attachmentFieldNow\(record\)/g) || []).length, 2, "_sendPacket and _sentHashFor, from the bytes held now");
    assert.match(methodBody("async _propagateMessage(contact, outMsg)"), /attachments = await this\._attachmentField\(record\);/);
    assert.equal(app.match(/fields\.set\(FIELD_(FILE_ATTACHMENTS|IMAGE)\b|fields\.set\(Field\.(FILE_ATTACHMENTS|IMAGE)\b/g), null, "no send writes either field itself");
    // The composer holds a picked file as it will leave (the one place a picked file is read).
    assert.match(methodBody("async _addAttachments(chatId, files)"), /const bytes = withoutLocation\(new Uint8Array\(await file\.arrayBuffer\(\)\)\);\s*if \(!bytes\) \{/);
    assert.equal((app.match(/\.arrayBuffer\(\)/g) || []).length, 1);
});

test("a photo leaves as 0x06, which MeshChat and Sideband show inline: the last picture, the rest as files (James, 2026-10-17)", () => {
    const pick = (...names) => outgoingImage(names);
    assert.deepEqual(pick("photo_1.jpg"), { index: 0, type: "jpg" });
    assert.deepEqual(pick("IMG_0001.JPG"), { index: 0, type: "jpg" }, "lower case");
    for (const type of ["jpeg", "png", "gif", "webp"]) assert.deepEqual(pick(`a.${type}`), { index: 0, type });
    // heic: neither a browser's <img> nor Sideband shows it.
    assert.equal(pick(), null);
    assert.equal(pick("a.heic", "b.pdf", "jpg", "c.jpg.zip"), null);
    assert.deepEqual(pick("a.jpg", "b.png", "c.pdf"), { index: 1, type: "png" }, "the last picture");

    // Written and read back: three photos and a file arrive in the order sent.
    const bytes = (n) => Buffer.from([n]);
    const sent = [["a.jpg", bytes(1)], ["b.jpg", bytes(2)], ["notes.pdf", bytes(3)], ["c.webp", bytes(4)]];
    const fields = new Map([[0x0C, "ticket"]]);
    setAttachmentFields(fields, sent);
    assert.deepEqual([...fields.keys()], [0x0C, 5, 6], "0x05 then 0x06, after what was there");
    assert.deepEqual(fields.get(6), ["webp", bytes(4)]);
    const back = attachmentsFromFields(decode(encode(fields)));
    assert.deepEqual(back.map((a) => [a.field, Buffer.from(a.bytes)[0]]), [[5, 1], [5, 2], [5, 3], [6, 4]]);
    assert.equal(back[3].mime, "image/webp");

    const only = new Map();
    setAttachmentFields(only, [["IMG_1.jpg", bytes(9)]]);
    assert.deepEqual([...only.keys()], [6], "one photo: no 0x05 at all");
    const files = new Map();
    setAttachmentFields(files, [["a.heic", bytes(1)], ["b.pdf", bytes(2)]]);
    assert.deepEqual([...files.keys()], [5], "no picture: 0x05 alone, as before");
});

test("its propagated copy is the same message, attachments and hash, even read back from the store", async () => {
    const s = await sender();
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    s.self.sendMessage(c, "photo", [file("a.png", 50_000, 2)]);
    await settle();
    const rec = s.MsgStore.get(c.destHash)[0];
    assert.equal(s.Attachments.peek(rec.attachments[0].key) === null, true, "no longer in memory: the copy reads it back");
    await s.self._propagateMessage(c, rec);
    assert.equal(s.copies().length, 1, "handed to lib/lxmf to upload");
    assert.ok(same(s.copies()[0].message.packed, s.direct()[0].message.packed), "byte for byte the direct message, so the recipient keeps one");
    assert.equal(s.copies()[0].message.hashHex, s.direct()[0].message.hashHex);
});

test("to a distro address: propagated only, with its attachments", async () => {
    const s = await sender();
    const c = contactOf(await Identity.create(), { isDistro: true });
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [file("x.png", 2000, 5)]);
    await settle();
    assert.equal(s.direct().length, 0, "no direct attempt");
    const fallback = s.timers.find((t) => t.ms === 0);
    fallback.f();
    await settle();
    assert.equal(s.copies().length, 1);
    const fields = s.copies()[0].message.fields;
    assert.deepEqual([fields.get(6)[0], Buffer.from(fields.get(6)[1]).length, fields.has(5)], ["png", 2000, false]);
    assert.equal(s.MsgStore.get(c.destHash).find((m) => m.id === rec.id).status, "propagated");
});

test("refused before anything is stored: too many, over LXMF's limit, over the node's per-sync limit", async () => {
    const s = await sender({ perSyncKb: 256 });
    const c = contactOf(await Identity.create());
    assert.throws(() => s.self.sendMessage(c, "", Array.from({ length: 6 }, (_, i) => file(`${i}.png`, 10))), /At most 5 attachments/);
    assert.throws(() => s.self.sendMessage(c, "", [file("huge.jpg", 1_000_000)]), /An LXMF message can be at most 1\.00 MB/);
    assert.throws(() => s.self.sendMessage(c, "", [file("big.jpg", 300_000)]), /takes at most 256 KB at a time/);
    assert.deepEqual(s.MsgStore.get(c.destHash), [], "nothing stored, nothing sent: the composer keeps it");
    await settle();
    assert.equal(s.lxmf.sent.length, 0);
    const ok = await sender({ perSyncKb: 10_240 });
    assert.equal(ok.self.sendMessage(c, "", [file("big.jpg", 900_000)]).status, "sending", "900 KB goes with staging's limits");
    await settle();
});

test("_sendPacket's own check of the message as built: over LXMF's limit it is failed, with why, never sent", async () => {
    const s = await sender();
    const c = contactOf(await Identity.create());
    const rec = s.MsgStore.add(c.destHash, { dir: "out", content: "", status: "sending" });
    s.self._keepAttachments(s.MsgStore, c.destHash, rec, [{ name: "x.bin", mime: "application/octet-stream", bytes: Buffer.alloc(1_000_000), field: 5 }]);
    let failed = null;
    await assert.rejects(s.self._sendPacket(c.destHash, c.publicKey, "", rec.id, null, (id) => { failed = id; }), /at most 1\.00 MB/);
    assert.equal(failed, rec.id);
    assert.match(s.MsgStore.get(c.destHash)[0].sendError, /at most 1\.00 MB/);
    assert.equal(s.lxmf.sent.length, 0);
});

test("the propagated copy over the node's per-sync limit is not uploaded, and the record says why", async () => {
    const s = await sender({ perSyncKb: 10 });
    const c = contactOf(await Identity.create());
    const rec = s.MsgStore.add(c.destHash, { dir: "out", content: "", status: "sending", srcHash: lxmfHash(s.me) });
    s.self._keepAttachments(s.MsgStore, c.destHash, rec, [{ name: "p.png", mime: "image/png", bytes: Buffer.alloc(20_000), field: 5 }]);
    await s.self._propagateMessage(c, s.MsgStore.get(c.destHash)[0]);
    assert.equal(s.copies().length, 0);
    assert.match(s.MsgStore.get(c.destHash)[0].sendError, /over the 10 KB the propagation node takes/);
});

test("a DM queued before initialization (or a reload) is sent with its attachments read back from the store", async () => {
    const backend = memoryBackend({ persistent: true });
    const before = await sender({ backend, initialized: false });
    const c = contactOf(await Identity.create());
    before.contacts.set(c.destHash, c);
    const queued = before.self.sendMessage(c, "later", [file("q.png", 30_000, 6)]);
    assert.equal(queued.status, "queued");
    await settle();
    assert.equal(before.Attachments.peek(queued.attachments[0].key) === null, true);
    before.self._initialized = true;
    await before.self._dispatchQueued();
    await settle();
    const [sent] = before.direct();
    assert.ok(sent, "dispatched");
    assert.equal(Buffer.from(sent.message.fields.get(6)[1]).length, 30_000, "the photo, as 0x06");
    // A boolean: node's assert runs out of memory describing 30 KB of bytes.
    assert.equal(before.Attachments.peek(queued.attachments[0].key) === null, true, "and let go after");

    // Session-only bytes do not survive the reload: the message fails, saying why.
    const session = await sender({ backend: Promise.reject(new Error("no IndexedDB")), initialized: false });
    session.contacts.set(c.destHash, c);
    const q2 = session.self.sendMessage(c, "", [file("s.png", 100)]);
    await settle();
    session.Attachments._mem.clear();   // what a reload leaves
    session.self._initialized = true;
    await session.self._dispatchQueued();
    await settle();
    const after = session.MsgStore.get(c.destHash).find((m) => m.id === q2.id);
    assert.equal(after.status, "failed");
    assert.match(after.sendError, /kept for an earlier session only/);
    assert.equal(session.lxmf.sent.length, 0, "never sent without its attachment");
});

test("queued messages go oldest first, a text queued after a photo after the photo, each once", async () => {
    // _dispatchQueued's promise: until 2026-09-30 only a DM with attachments
    // waited for its bytes, so a later text was sent, and stamped, before it
    // (review of adee619).
    const backend = memoryBackend({ persistent: true });
    const s = await sender({ backend, initialized: false });
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    s.self.sendMessage(c, "first", []);
    s.self.sendMessage(c, "", [file("q.png", 30_000, 6)]);
    s.self.sendMessage(c, "after the photo", []);
    await settle();
    s.MsgStore.get(c.destHash).forEach((m, i) => s.MsgStore.update(c.destHash, m.id, { timestamp: 1000 + i }));
    // And a group message queued between the photo and the last text.
    const storage = memoryStorage();
    const GroupMsgStore = build("GroupMsgStore", { sGet: storage.sGet, sSet: storage.sSet, Date });
    const groupId = "9".repeat(32);
    GroupMsgStore.add(groupId, { dir: "out", content: "to the group", status: "queued", waitFor: "init" });
    GroupMsgStore.update(groupId, GroupMsgStore.get(groupId)[0].id, { timestamp: 1001.5 });
    install(s.self, {
        ContactStore: { getAll: () => [c] }, MsgStore: s.MsgStore, GroupStore: { getAll: () => [{ groupId }] }, GroupMsgStore,
        ChannelStore: { getAll: () => [] }, ChannelMsgStore: { get: () => [] },
        Attachments: s.Attachments, Harness: { error() {} }, console: quiet,
    }, ["_dispatchQueued()"]);
    const order = [];
    const dispatch = s.self._dispatchMessage;
    s.self._dispatchMessage = (contact, msg) => { order.push(msg.content || "[photo]"); return dispatch.call(s.self, contact, msg); };
    s.self._dispatchGroupMessage = async (id, msg) => { order.push(`group: ${msg.content}`); };
    s.self._initialized = true;
    // A second initialization signal while the first run reads the photo.
    await Promise.all([s.self._dispatchQueued(), s.self._dispatchQueued()]);
    await settle();
    assert.deepEqual(order, ["first", "[photo]", "group: to the group", "after the photo"], "in order, and none twice");
    const stamps = s.MsgStore.get(c.destHash).map((m) => m.lxmfTimestamp);
    assert.ok(stamps.every((t, i) => i === 0 || t >= stamps[i - 1]), `stamped in order: ${stamps}`);
    assert.equal(s.MsgStore.get(c.destHash).filter((m) => m.status === "sending").length, 3);
});

// ── progress ────────────────────────────────────────────────────────────────

test("progress is 0.10 + 0.90 x fraction, only ever up, across the message's transfers", () => {
    assert.equal(PROGRESS_START, 0.10);
    assert.equal(transferProgress(0), 0.10);
    assert.equal(transferProgress(1), 1);
    assert.equal(transferProgress(0.5), 0.55);
    assert.equal(transferProgress(7), 1);
    assert.equal(transferProgress(NaN), 0.10);
    const t = new SendTransfers();
    const direct = t.begin("m", "direct");
    const copy = t.begin("m", "propagated");
    assert.equal(t.progress(direct, 0.2), transferProgress(0.2));
    assert.equal(t.progress(copy, 0.1), null, "a slower parallel transfer cannot pull the bar back");
    assert.equal(t.progress(direct, 0.2), null, "no change, no report");
    assert.equal(t.progress(copy, 0.5), transferProgress(0.5));
    assert.equal(t.progressOf("m"), transferProgress(0.5));
    t.settle("m");
    assert.equal(t.progress(copy, 0.9), null, "nothing reported once the message has its outcome");
    assert.equal(t.progressOf("m"), null);
});

test("a real Resource's progress reaches the message through _followTransfer, rising to 1.0", async () => {
    // Two lib/lxmf clients joined in process: a direct message too long for a
    // link packet goes as a Resource, whose steps are the message's
    // `progress` events (LXMF_BEHAVIOUR.md §6.2).
    const medium = new Medium();
    const a = await addClient(medium, "a");
    const b = await addClient(medium, "b");
    await introduce(a, b);
    const self = { _onSendProgress: [], _sendTransfers: new SendTransfers() };
    install(self, {}, ["_followTransfer(outgoing, convHash, msgId, leg)"]);
    const seen = [];
    self._onSendProgress.push((conv, id, p) => seen.push([conv, id, p]));
    const outgoing = a.client.send(await a.client.compose({ to: b.client.address, content: "x".repeat(100_000), notify: false }), { method: "direct" });
    self._followTransfer(outgoing, "c".repeat(32), "msg1", "direct");
    await medium.advance(30);
    assert.equal(outgoing.state, "delivered");
    assert.ok(seen.length >= 3, `several reports: ${seen.length}`);
    assert.ok(seen.every(([conv, id]) => conv === "c".repeat(32) && id === "msg1"));
    const values = seen.map(([, , p]) => p);
    assert.ok(values.every((v, i) => i === 0 || v > values[i - 1]), "strictly rising");
    assert.ok(values[0] >= 0.10);
    assert.equal(values.at(-1), 1);
    assert.equal(self._sendTransfers.inFlight("msg1"), false, "ended");
});

// ── a captured clock ────────────────────────────────────────────────────────

function fakeClock() {
    let now = 0;
    let seq = 0;
    const timers = new Map();
    return {
        now: () => now,
        setTimer: (fn, ms) => { timers.set(++seq, { fn, at: now + ms }); return seq; },
        clearTimer: (id) => timers.delete(id),
        advance(ms) {
            const until = now + ms;
            for (;;) {
                const next = [...timers.entries()].filter(([, t]) => t.at <= until).sort((x, y) => x[1].at - y[1].at)[0];
                if (!next) break;
                timers.delete(next[0]);
                now = next[1].at;
                next[1].fn();
            }
            now = until;
        },
    };
}

// ── the send ceiling and the propagation fallback ───────────────────────────

/** _dispatchMessage, _armSendCeiling and _failSending on captured timers. */
function dispatcher() {
    const clock = fakeClock();
    const storage = memoryStorage();
    const MsgStore = build("MsgStore", { sGet: storage.sGet, sSet: storage.sSet, Harness: { recordInbound() {} }, Date });
    const timers = [];
    const env = {
        MsgStore, Harness: { error() {} }, console: quiet, propagationFailure,
        ContactStore: { propagationDelay: () => 5, setReachable() {} },
        setTimeout: (f, ms) => { const t = { f, ms, at: clock.now() + ms }; timers.push(t); return t; },
        clearTimeout: (t) => { if (t) t.cleared = true; },
    };
    const transfers = new SendTransfers({ now: clock.now });
    const self = {
        _onMsg: [], _pendingTimeouts: new Map(), _sendTransfers: transfers, _propagationCopies: new Map(), _stampingSends: new Map(),
        _liveSends: new Set(), // the sends this session made (LXMF_BEHAVIOUR.md §11.1)
        _decideMessageName: () => null, _recordNameDelivered() {},
        sendingIdentity: () => ({ hash: "a".repeat(32), isDistro: false }),
    };
    install(self, env, ["async _dispatchMessage(contact, outMsg)", "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)"]);
    const fire = (t) => { t.fired = true; t.f(); };
    const pending = (ms) => timers.filter((t) => t.ms === ms && !t.fired && !t.cleared);
    return { clock, MsgStore, timers, transfers, self, fire, pending };
}

test("the 30 s ceiling does not fail a send whose Resource is still moving; the Resource's end decides", () => {
    const d = dispatcher();
    const conv = "c".repeat(32);
    const rec = d.MsgStore.add(conv, { dir: "out", content: "", status: "sending" });
    const transfer = d.transfers.begin(rec.id, "direct", "direct");
    d.self._armSendCeiling(conv, rec.id);
    for (let i = 1; i <= 10; i++) { d.clock.advance(3_000); d.transfers.progress(transfer, i / 20); }
    d.fire(d.pending(30_000)[0]);
    assert.equal(d.MsgStore.get(conv)[0].status, "sending", "still moving at 30 s: not failed");
    assert.equal(d.pending(30_000).length, 0, "nothing re-armed while it moves");
    // The direct Resource fails (its own watchdog, a refusal, the link
    // closing): the ceiling runs again from there, giving the propagated
    // copy it starts the same 30 s.
    d.transfers.end(transfer, false, new Error("the link closed"));
    assert.equal(d.pending(30_000).length, 1);
    d.fire(d.pending(30_000)[0]);
    assert.equal(d.MsgStore.get(conv)[0].status, "failed");
});

test("a text DM with nothing in flight still fails at the ceiling, as before", () => {
    const d = dispatcher();
    const conv = "c".repeat(32);
    const rec = d.MsgStore.add(conv, { dir: "out", content: "hi", status: "sending" });
    d.self._armSendCeiling(conv, rec.id);
    d.fire(d.pending(30_000)[0]);
    assert.equal(d.MsgStore.get(conv)[0].status, "failed");
});

test("the propagation fallback waits while the direct Resource moves, then goes after 5 s of quiet (Timer P)", async () => {
    const d = dispatcher();
    const peer = { destHash: "d".repeat(32), publicKey: "00", isDistro: false };
    const rec = d.MsgStore.add(peer.destHash, { dir: "out", content: "", status: "sending" });
    let transfer;
    d.self._sendPacket = async (hash, key, content, id) => { transfer = d.transfers.begin(id, "direct"); };
    const copies = [];
    d.self._propagateMessage = async (contact, msg) => { copies.push(msg.id); };
    await d.self._dispatchMessage(peer, rec);
    const [fallback, ceiling] = d.timers;
    assert.deepEqual([fallback.ms, ceiling.ms], [5_000, 30_000], "armed as before: the fallback, then the ceiling");
    d.clock.advance(4_000);
    d.transfers.progress(transfer, 0.3);
    d.clock.advance(1_000);
    d.fire(fallback);
    assert.deepEqual(copies, [], "moving 1 s ago: no second upload of the photo");
    const rearmed = d.pending(4_000);
    assert.equal(rearmed.length, 1, "it waits the rest of the quiet window");
    d.clock.advance(4_000);
    d.fire(rearmed[0]);
    assert.deepEqual(copies, [rec.id], "5 s without activity: the copy goes");
});

test("a fallback with nothing moving goes at once, as before", async () => {
    const d = dispatcher();
    const peer = { destHash: "e".repeat(32), publicKey: "00", isDistro: false };
    const rec = d.MsgStore.add(peer.destHash, { dir: "out", content: "text", status: "sending" });
    d.self._sendPacket = async () => {};
    const copies = [];
    d.self._propagateMessage = async (contact, msg) => { copies.push(msg.id); };
    await d.self._dispatchMessage(peer, rec);
    d.fire(d.timers[0]);
    assert.deepEqual(copies, [rec.id]);
});

// ── the legs: the last way to deliver it failing is the outcome, at once ────

test("legs: a message fails when the last open way to deliver it fails, not before, and never after its outcome", () => {
    const t = new SendTransfers();
    t.openLeg("m", "direct");
    t.openLeg("m", "propagated");
    assert.equal(t.legFailed("m", "direct"), false, "the copy can still deliver it");
    assert.equal(t.legFailed("m", "propagated"), true, "nothing left");
    assert.equal(t.legFailed("m", "propagated"), false, "a leg fails once");
    t.openLeg("n", "propagated");
    assert.equal(t.legFailed("n", "direct"), false, "a leg never opened decides nothing");
    t.begin("n", "a transfer still ending", "direct");
    t.settle("n");
    assert.equal(t.legFailed("n", "propagated"), false, "a message with its outcome is not failed again");
    t.openLeg("n", "direct");
    assert.equal(t.legFailed("n", "direct"), false, "nor by a leg opened after it");
    assert.equal(t.legFailed("never", "direct"), false);
    // The ceiling's deferral is told which leg ended, and why.
    const ended = [];
    const h = t.begin("o", "propagated transfer of o", "propagated");
    t.deferCeiling("o", (...a) => ended.push(a));
    const error = new Error("the peer rejected the resource");
    t.end(h, false, error);
    assert.deepEqual(ended, [[false, "propagated", error]]);
});

/** The sender whose uploads and direct attempts the test ends (lib/lxmf's outgoing messages, answered by hand). */
async function legged(options = {}) {
    const s = await sender({ ...options, auto: false });
    const status = (c, id) => s.MsgStore.get(c.destHash).find((m) => m.id === id);
    return { ...s, uploads: s.copies, directs: s.direct, status };
}

test("to a distro address, its upload failing fails the message at once, saying why; no ceiling decides it", async () => {
    const s = await legged();
    const c = contactOf(await Identity.create(), { isDistro: true });
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [file("x.png", 2000, 5)]);
    await settle();
    s.timers.find((t) => t.ms === 0).f();
    await settle();
    assert.equal(s.uploads().length, 1, "the copy is moving");
    assert.equal(s.status(c, rec.id).status, "sending");
    s.uploads()[0].uploadFailed(new Error("the peer rejected the resource"));
    await settle();
    const after = s.status(c, rec.id);
    assert.equal(after.status, "failed", "the Resource's failure is the outcome, now");
    assert.equal(after.sendError, "the upload to the propagation node failed (the peer rejected the resource)");
    assert.equal(s.self._pendingTimeouts.has(rec.id), false, "its ceiling has nothing left to do");
});

test("to a distro address, the ceiling ran out while its upload moved: the upload's failure fails it then, with why", async () => {
    const s = await legged();
    const c = contactOf(await Identity.create(), { isDistro: true });
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [file("x.png", 2000, 5)]);
    await settle();
    s.timers.find((t) => t.ms === 0).f();
    await settle();
    // Moving: lib/lxmf reports the upload's steps as progress.
    s.uploads()[0].outgoing.emit("progress", { sent: 1, total: 4, method: "propagated" });
    s.timers.find((t) => t.ms === 30_000).f();
    assert.equal(s.status(c, rec.id).status, "sending", "moving at 30 s: its transfer decides");
    s.uploads()[0].uploadFailed(new Error("the link closed"));
    await settle();
    assert.equal(s.status(c, rec.id).status, "failed");
    assert.equal(s.status(c, rec.id).sendError, "the upload to the propagation node failed (the link closed)");
    assert.equal(s.timers.filter((t) => t.ms === 30_000).length, 1, "no second 30 s");
});

test("direct failed, then its copy's upload failed: failed at once; while the copy moves it is still sending", async () => {
    const s = await legged();
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [file("p.png", 50_000, 3)]);
    await settle();
    assert.equal(s.directs().length, 1);
    s.directs()[0].fail();
    await settle();
    assert.equal(s.uploads().length, 1, "the direct failure started the copy");
    assert.equal(s.status(c, rec.id).status, "sending", "the copy can still deliver it");
    s.uploads()[0].uploadFailed(new Error("the link closed"));
    await settle();
    assert.equal(s.status(c, rec.id).status, "failed");
    assert.match(s.status(c, rec.id).sendError, /the upload to the propagation node failed \(the link closed\)/);
});

test("the copy's upload failed while the direct attempt was still open: the direct decides, and its failure is the outcome at once", async () => {
    const s = await legged();
    const c = contactOf(await Identity.create());
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [file("p.png", 50_000, 3)]);
    await settle();
    s.timers.find((t) => t.ms === 5_000).f();   // the propagation delay, nothing moving
    await settle();
    s.uploads()[0].uploadFailed(new Error("the peer rejected the resource"));
    await settle();
    assert.equal(s.status(c, rec.id).status, "sending", "the direct attempt is still open");
    s.directs()[0].fail();
    await settle();
    assert.equal(s.uploads().length, 1, "no second copy");
    assert.equal(s.status(c, rec.id).status, "failed");
    assert.match(s.status(c, rec.id).sendError, /the peer rejected the resource/, "why, from the copy");

    // And a direct proof after the copy failed still delivers it.
    const t = await legged();
    t.contacts.set(c.destHash, c);
    const ok = t.self.sendMessage(c, "", [file("p.png", 50_000, 3)]);
    await settle();
    t.timers.find((x) => x.ms === 5_000).f();
    await settle();
    t.uploads()[0].uploadFailed(new Error("the peer rejected the resource"));
    await settle();
    t.directs()[0].prove();
    assert.equal(t.status(c, ok.id).status, "proved");
});

test("a parked copy flushed after a reload: its upload failing fails it at once", async () => {
    const s = await legged();
    const c = contactOf(await Identity.create(), { isDistro: true });
    s.contacts.set(c.destHash, c);
    install(s.self, { MsgStore: s.MsgStore, ContactStore: { getAll: () => [c] }, console: quiet }, ["async _flushPropagation()"]);
    const rec = s.MsgStore.add(c.destHash, { dir: "out", content: "", status: "queued", waitFor: "propagation", srcHash: lxmfHash(s.me) });
    s.self._keepAttachments(s.MsgStore, c.destHash, rec, [{ name: "q.png", mime: "image/png", bytes: Buffer.alloc(3000, 1), field: 5 }]);
    await settle();
    const flushed = s.self._flushPropagation();
    await settle();
    assert.equal(s.uploads().length, 1);
    s.uploads()[0].uploadFailed(new Error("the peer rejected the resource"));
    await flushed;
    await settle();
    assert.equal(s.status(c, rec.id).status, "failed");
});

test("the node's per-sync limit refusing the copy, with no direct attempt open: failed at once, with why", async () => {
    const s = await legged({ perSyncKb: 10_240 });
    const c = contactOf(await Identity.create(), { isDistro: true });
    s.contacts.set(c.destHash, c);
    const rec = s.self.sendMessage(c, "", [file("x.png", 30_000, 5)]);
    await settle();
    s.self._cfg.propagationLimits = { perTransferKb: 256, perSyncKb: 10 };   // the node announced less meanwhile
    s.timers.find((t) => t.ms === 0).f();
    await settle();
    assert.equal(s.uploads().length, 0, "not uploaded");
    assert.equal(s.status(c, rec.id).status, "failed");
    assert.match(s.status(c, rec.id).sendError, /over the 10 KB the propagation node takes/);
});

test("the ceiling ran out while the copy moved: the copy's failure fails it then, not 30 s later", () => {
    const d = dispatcher();
    const conv = "c".repeat(32);
    const rec = d.MsgStore.add(conv, { dir: "out", content: "", status: "sending" });
    d.transfers.openLeg(rec.id, "direct");      // a direct packet with no proof yet
    d.transfers.openLeg(rec.id, "propagated");
    const copy = d.transfers.begin(rec.id, "propagated", "propagated");
    d.self._armSendCeiling(conv, rec.id);
    d.fire(d.pending(30_000)[0]);
    assert.equal(d.MsgStore.get(conv)[0].status, "sending", "moving at 30 s");
    d.transfers.end(copy, false, new Error("the peer rejected the resource"));
    assert.equal(d.MsgStore.get(conv)[0].status, "failed", "its ceiling has run out and nothing else is to come");
    assert.match(d.MsgStore.get(conv)[0].sendError, /the peer rejected the resource/);
    assert.equal(d.pending(30_000).length, 0, "no second 30 s");
});

// ── groups take no attachment ───────────────────────────────────────────────

const REFUSAL = constValue("GROUP_ATTACHMENT_REFUSAL");

test("the paperclip in a group says why a group takes no attachment", () => {
    assert.match(REFUSAL, /group messages that are relayed carry text only, in every Retichat client/);
    const notices = [];
    const app = { state: { activeHash: "g".repeat(32) }, _composerNotice: (t) => notices.push(t) };
    install(app, { GroupStore: { isGroupChat: () => true }, ChannelStore: { get: () => null }, GROUP_ATTACHMENT_REFUSAL: REFUSAL }, ["_pickAttachments()"]);
    app._pickAttachments();
    assert.deepEqual(notices, [REFUSAL]);
});

function composer({ chat, group = false, attachments = [], text = "", refusal = null }) {
    const notices = [];
    const sent = [];
    const ta = { value: text, style: {} };
    const app = {
        state: { activeHash: chat }, _pendingAttachments: new Map(attachments.length ? [[chat, attachments]] : []),
        _composerNotice: (t) => notices.push(t), _syncOpenChatMessages() {}, _refreshSidebar() {}, _scrollChatBottom() {},
        _renderComposerTray() {},
    };
    install(app, {
        document: { getElementById: () => ta }, requestAnimationFrame() {}, alert: (m) => assert.fail(m), console: quiet,
        GroupStore: { isGroupChat: () => group }, ChannelStore: { get: () => null },
        ContactStore: { get: (h) => ({ destHash: h, publicKey: "00" }) },
        GROUP_ATTACHMENT_REFUSAL: REFUSAL,
        RnsClient: {
            attachmentRefusal: () => refusal,
            sendMessage: (c, content, atts) => sent.push({ content, atts }),
            sendGroupMessage: async (id, content) => sent.push({ group: id, content }),
        },
    }, ["sendMessage()"]);
    return { app, notices, sent, ta };
}

test("a group message with attachments is refused in the composer; nothing is sent", () => {
    const c = composer({ chat: "g".repeat(32), group: true, attachments: [file("a.png", 3)], text: "look" });
    c.app.sendMessage();
    assert.deepEqual(c.notices, [REFUSAL]);
    assert.deepEqual(c.sent, []);
    assert.equal(c.ta.value, "look", "the draft stays");
});

test("a DM over its limits is refused in the composer with why; the draft and the attachments stay", () => {
    const c = composer({ chat: "d".repeat(32), attachments: [file("big.jpg", 3)], text: "caption", refusal: "too big because" });
    c.app.sendMessage();
    assert.deepEqual(c.notices, ["too big because"]);
    assert.deepEqual(c.sent, []);
    assert.equal(c.ta.value, "caption");
    assert.equal(c.app._pendingAttachments.get("d".repeat(32)).length, 1);

    const ok = composer({ chat: "d".repeat(32), attachments: [file("a.jpg", 3)], text: "" });
    ok.app.sendMessage();
    assert.equal(ok.sent.length, 1, "a captionless attachment sends");
    assert.equal(ok.sent[0].content, "");
    assert.equal(ok.sent[0].atts.length, 1);
    assert.equal(ok.app._pendingAttachments.size, 0, "and the tray empties");
});
