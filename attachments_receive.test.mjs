/**
 * RECEIVING ATTACHMENTS — every path a message reaches the web client by keeps
 * what it carries, at the size it was sent:
 *
 *   lib/lxmf's client (lib/lxmf/client.js) and connect()'s handling of each
 *   message it hands over (_recordOf, then _takeLxmfMessage): an
 *   opportunistic packet, a link packet, a link Resource, and a message
 *   fetched from the propagation node (/get);
 *   _handleDistroBlob: a blob for this device's distro (rfed.link push, the
 *   stream, /distro/pull), and a §17.11 sent-copy from a sibling device;
 *   _handleGroupMessage: a group message.
 *
 * The ticket trap (LXMF-rust 06c40e1): a captionless attachment from a sender
 * that includes its ticket is a message, never a delivery notification; the
 * reference's ticket [expires, ticket] is never looked up as one of ours, and
 * makes no delivery notification (LXMF_BEHAVIOUR.md §9); and
 * _handleDistroBlob answers false (rfed's push gets that answer) whenever it
 * kept nothing.
 *
 * These run the real shipped code: lib/lxmf's client on an endpoint of
 * lxmf-tests/helpers.js's medium (a sender's endpoint and a propagation node
 * there too), the message handler, _keepAttachments, _onDeliveryNotification,
 * _fetchPropagatedMessages, _handleDistroBlob and _handleGroupMessage cut out
 * of app.js (test_app_source.mjs), the real MsgStore and ContactStore, and an
 * attachment store over a memory backend.
 *
 * Run: node --test attachments_receive.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { concat, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { packMessage, transientIdOf, DELIVERY_LIMIT_BYTES } from "./lib/lxmf/index.js";
import { sha256 } from "./lib/hashes.js";
import { AttachmentStore, memoryBackend } from "./lib/attachment_store.js";
import { Medium, addClient, addNode } from "./lxmf-tests/helpers.js";
import {
    appImports, build, constValue, install, installGroupSelf, installMethods, memoryStorage, messageHandler, RECORD_METHODS, recordEnv,
    until, failOnSilentThrows,
} from "./test_app_source.mjs";
import { recordOf, lxmfHash, appFunction, GROUP_FIELDS, Identity } from "./test_group_net.mjs";

failOnSilentThrows();

/** Every name app.js imports, as the page binds it: the methods below are compiled over it. */
const IMPORTS = await appImports();
const quiet = { log() {}, warn() {}, error() {} };
const sha = (b) => toHex(sha256(Uint8Array.from(b)));
const PLACEHOLDER = constValue("DISTRO_ATTACHMENT_PLACEHOLDER");
const WEB_TICKET = "0123456789abcdef";
const pythonTicket = () => [1_792_000_000.0, Buffer.alloc(16, 9)];   // LXMF include_ticket: [expires, ticket]
/** The top-level functions of app.js the message stores call. */
const PAGE_FUNCTIONS = { attachmentPreview: appFunction("attachmentPreview", {}), legacyNoticeActor: appFunction("legacyNoticeActor", {}) };

let clock = 1_790_000_000;
/** The full packing (destination | source | signature | payload), signed by `from` (lib/lxmf packMessage). */
async function lxm(from, toHash, content, fields = new Map()) {
    const m = await packMessage({
        source: from, destinationHash: fromHex(toHash), sourceHash: fromHex(lxmfHash(from)),
        timestamp: (clock += 1), title: "", content, fields,
    });
    const packed = Buffer.from(m.packed);
    packed.lxmfHash = m.hashHex;
    return packed;
}

/** A PNG-ish payload of exactly n bytes, distinct per seed. */
const payload = (n, seed = 1) => {
    const b = Buffer.alloc(n);
    for (let i = 0; i < n; i++) b[i] = (i * 31 + seed * 7) & 0xff;
    return b;
};

/** What a page keeps for a message: the stores and the attachment store. */
function page(me) {
    const storage = memoryStorage();
    const { sGet, sSet } = storage;
    const Harness = { recordInbound() {}, event() {}, error() {} };
    const ContactStore = build("ContactStore", { ...IMPORTS, sGet, sSet, Date, PeerRatchets: { rowAdded() {} } });
    ContactStore.init();
    const MsgStore = build("MsgStore", { sGet, sSet, Harness, Date, ...PAGE_FUNCTIONS });
    const GroupMsgStore = build("GroupMsgStore", { sGet, sSet, Date, ContactStore, ...PAGE_FUNCTIONS });
    const DistroSeen = build("DistroSeen", { sGet, sSet });
    const backend = memoryBackend({ persistent: true });
    const Attachments = new AttachmentStore(backend, { warn() {} });
    const groups = new Map();
    const GroupStore = { getAll: () => [...groups.values()], get: (id) => groups.get(id) ?? null, memberStatus: () => undefined,
        isClosed: () => false, heldChanges: () => [], _save() {} };
    const self = {
        _onMsg: [], _pendingTickets: new Map(), _onAttachmentState: [], ownHash: lxmfHash(me), _learnDistroSibling() {},
        _handleDistroIdentityTransfer() {},
    };
    install(self, { ...IMPORTS, MsgStore, GroupMsgStore, ContactStore, GroupStore, Attachments, console: quiet }, [
        "_keepAttachments(store, convHash, record, found, fieldsUnreadable = null)",
        "_findRecord(msgId)",
        "async attachmentsFor(msgId)",
    ]);
    install(self, {
        ...IMPORTS, GroupStore, GroupMsgStore, ContactStore, console: quiet, Date,
        ownLxmfDestinationHash: () => lxmfHash(me),
        // The group rule is not what this tests: it lets the plain post
        // through, and the post is its source's own (privacy_filter.test.mjs
        // pins the rule and GROUP_SENDER).
        PrivacyFilter: { groupAccepts: () => true, groupMember: (group, src) => src },
    }, ["_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)"]);
    // Who the user is in the group (GROUPS-DISTRO-DESIGN.md §9.1): this device.
    installGroupSelf(self, { GroupStore, own: lxmfHash(me), me });
    return { me, storage, Harness, ContactStore, MsgStore, GroupMsgStore, DistroSeen, Attachments, backend, groups, self };
}

/**
 * lib/lxmf's client as connect() builds it, on its own endpoint of an
 * lxmf-tests/helpers.js medium (no privacy filter in front: these are about
 * the handler), with connect()'s handling behind it: each message it hands
 * over recorded (_recordOf) and taken (_takeLxmfMessage), one after another
 * (test_app_source.mjs messageHandler), each delivery notification given to
 * _onDeliveryNotification.
 */
async function recipient() {
    const me = await Identity.create();
    const p = page(me);
    const medium = new Medium();
    const side = await addClient(medium, "this device", { identity: me });
    const lxmf = side.client;
    p.self._endpoint = side.endpoint;
    installMethods(p.self, { ...IMPORTS, MsgStore: p.MsgStore, console: quiet }, ["_onDeliveryNotification({ message })"]);
    const handle = messageHandler({
        ...IMPORTS, Harness: p.Harness, console: quiet, RnsClient: { ownHash: lxmf.addressHex }, ContactStore: p.ContactStore, MsgStore: p.MsgStore,
    })(p.self);
    let chain = Promise.resolve();
    const errors = [];
    lxmf.on("message", (event) => {
        chain = chain.then(() => handle(event)).catch((e) => { errors.push(e); });
    });
    lxmf.on("notification", (event) => p.self._onDeliveryNotification(event));
    /** Waits until lib/lxmf, its endpoints and the handler are done. */
    async function settle() {
        for (let i = 0; i < 1000; i++) {
            const before = chain;
            await new Promise((r) => setImmediate(r));
            await medium.settle();
            await chain;
            if (before === chain) {
                if (errors.length) throw errors.shift();
                return;
            }
        }
        throw new Error("the recipient did not settle");
    }
    const proofs = [];
    return {
        ...p, medium, lxmf, endpoint: side.endpoint, proofs, settle, myHash: lxmf.addressHex,
        /** `packed` (a full packing) as an opportunistic packet to lib/lxmf's lxmf.delivery; its proof is recorded. */
        async packet(packed) {
            await settle();
            lxmf.delivery.emit("packet", { plaintext: Uint8Array.from(packed.subarray(16)), hops: 1, prove: async () => { proofs.push(1); } });
            await settle();
        },
    };
}

/** A sender's link to the recipient's lxmf.delivery: an endpoint of the same
 *  medium that knows the recipient's key, as a sender's LXMF opens it. */
async function deliveryLink(r) {
    const sender = r.medium.add("sender");
    await sender.endpoint.remember({ publicKey: r.me.publicKey, name: "lxmf.delivery" });
    const link = sender.endpoint.openLink(r.lxmf.address);
    await r.medium.advance(1);
    await link.established;
    return link;
}

/** Moves the medium's time on, a second at a time, until `done` settles
 *  (within `seconds`), then lets the recipient take what arrived. */
async function within(r, done, seconds, what) {
    let over = false;
    done.then(() => { over = true; }, () => { over = true; });
    for (let t = 0; t < seconds && !over; t++) await r.medium.advance(1);
    assert.ok(over, `${what} within ${seconds} s`);
    await done;
    await r.settle();
}

/** The record of the message whose LXMF hash `h`, in the conversation with `peer`. */
const byHash = (r, peer, h) => r.MsgStore.get(peer).find((m) => m.lxmfHash === h);

/** What the store holds for message `msgId` (the staging hook,
 *  attachmentsFor), once each of its attachments' writes has landed: the
 *  record says so then ("saving" no more), written on the store's own
 *  promise of the write. */
async function storedBytes(r, msgId) {
    await until(r.storage.watch, () => (r.self._findRecord(msgId)?.record?.attachments ?? []).every((a) => a.stored !== "saving"),
        `the attachments of ${msgId} written to the attachment store`);
    return r.self.attachmentsFor(msgId);
}

// ── lib/lxmf's client: every direct path ────────────────────────────────────

test("an opportunistic packet: a small attachment is kept, with the message's LXMF hash on the record", async () => {
    const r = await recipient();
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const file = payload(40, 1);
    const p = await lxm(sender, r.myHash, "", new Map([[0x05, [["tiny.png", file]]]]));
    await r.packet(p);
    const rec = byHash(r, S, p.lxmfHash);
    assert.ok(rec, "stored, found by its LXMF hash");
    assert.equal(rec.content, "", "captionless: content stays empty");
    assert.equal(r.proofs.length, 1);
    assert.deepEqual(await storedBytes(r, rec.id), [{ name: "tiny.png", size: 40, sha256: sha(file), mime: "image/png", field: 5, stored: "persisted" }]);
});

test("a link Resource: a 200 KB photo arrives whole (hashmap updates and all), with its caption", async () => {
    const r = await recipient();
    const a = await deliveryLink(r);
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const photo = payload(200 * 1024, 2);
    const p = await lxm(sender, r.myHash, "a caption", new Map([[0x05, [["IMG_0001.jpg", photo]]]]));
    await within(r, a.sendResource(p).done, 30, "the photo's Resource");
    const rec = byHash(r, S, p.lxmfHash);
    assert.equal(rec.content, "a caption");
    assert.deepEqual(rec.attachments.map(({ name, size, sha256, field }) => ({ name, size, sha256, field })),
        [{ name: "IMG_0001.jpg", size: 204_800, sha256: sha(photo), field: 5 }]);
    const [got] = await storedBytes(r, rec.id);
    assert.equal(got.sha256, sha(photo), "byte for byte, read back from the store");
});

test("a link Resource: the staging matrix's largest photo (900 KB) arrives at its original size", async () => {
    const r = await recipient();
    const a = await deliveryLink(r);
    const sender = await Identity.create();
    const photo = payload(900 * 1024, 5);
    const p = await lxm(sender, r.myHash, "", new Map([[0x0C, pythonTicket()], [0x05, [["big.png", photo]]]]));
    assert.ok(p.length < DELIVERY_LIMIT_BYTES, "within LXMF's delivery limit, so the link takes it");
    await within(r, a.sendResource(p).done, 60, "the 900 KB Resource");
    const rec = byHash(r, lxmfHash(sender), p.lxmfHash);
    assert.equal(rec.content, "", "captionless, ticket and all: a message");
    const [got] = await storedBytes(r, rec.id);
    assert.deepEqual([got.size, got.sha256], [photo.length, sha(photo)]);
});

test("a link packet with a FIELD_IMAGE (Sideband, MeshChat): shown as an image named by its type", async () => {
    const r = await recipient();
    const a = await deliveryLink(r);
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const img = payload(60, 3);
    const p = await lxm(sender, r.myHash, "", new Map([[0x06, ["webp", img]]]));
    await within(r, (await a.send(p, { expectProof: true })).proved, 5, "the link packet's proof");
    const rec = byHash(r, S, p.lxmfHash);
    assert.deepEqual(rec.attachments.map(({ name, mime, field }) => ({ name, mime, field })), [{ name: "webp", mime: "image/webp", field: 6 }]);
});

/**
 * A propagation node on the recipient's medium (lxmf-tests/helpers.js
 * addNode), set as its node with its key known, and the app's fetch
 * (_fetchPropagatedMessages, over lib/lxmf's /get).
 */
async function propagationNode(r) {
    const node = await addNode(r.medium);
    await r.lxmf.setPropagationNode(node.dest.hash);
    await r.endpoint.remember({ publicKey: node.identity.publicKey, name: "lxmf.propagation" });
    const self = { _lxmf: r.lxmf, _cfg: { propagationNodeHash: toHex(node.dest.hash), propagationNodePubKey: toHex(node.identity.publicKey) }, _exchangeIsDown: () => false };
    install(self, { ...IMPORTS, Harness: r.Harness, console: quiet }, ["async _fetchPropagatedMessages()", "_needPropagationNode()"]);
    return {
        node,
        /** `packed` held at the node for the recipient, as an upload leaves
         *  it: its LXMF data, encrypted for the recipient. Gives its
         *  transient id (hex). */
        async hold(packed) {
            const data = concat(packed.subarray(0, 16), await r.me.encrypt(Uint8Array.from(packed.subarray(16))));
            const tid = toHex(await transientIdOf(data));
            if (!node.held.has(r.myHash)) node.held.set(r.myHash, new Map());
            node.held.get(r.myHash).set(tid, data);
            return tid;
        },
        async fetch() {
            const run = self._fetchPropagatedMessages();
            await r.medium.advance(10);
            await run;
            await r.settle();
        },
    };
}

test("propagated (/get): the fetched message keeps its attachment", async () => {
    const r = await recipient();
    const at = await propagationNode(r);
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const file = payload(5000, 4);
    const p = await lxm(sender, r.myHash, "from the node", new Map([[0x05, [["report.pdf", file]]]]));
    await at.hold(p);
    await at.fetch();
    const rec = byHash(r, S, p.lxmfHash);
    assert.equal(rec.content, "from the node");
    assert.deepEqual((await storedBytes(r, rec.id)).map(({ name, sha256, mime }) => ({ name, sha256, mime })),
        [{ name: "report.pdf", sha256: sha(file), mime: "application/pdf" }]);
});

test("propagated (/get): a fields map the old msgpack could not decode costs the attachments, never the message, and it is purged", async () => {
    // The task's "every receive path": /get ran its own msgpack pre-parse,
    // which threw on such a map before fromBytes could fall back, so the
    // message was lost, never purged, and downloaded again on every fetch
    // (review of adee619). lib/reticulum's msgpack reads the ext as a value
    // (attachments_fields.test.mjs): the 0x05 holding it is no list of
    // files, so it is skipped and counted.
    const r = await recipient();
    const at = await propagationNode(r);
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const tid = await at.hold(await lxmRaw(sender, r.myHash, "keep this text", Buffer.from([0x81, 0x05, 0xd4, 0x01, 0x00])));
    await at.fetch();
    const [rec] = r.MsgStore.get(S);
    assert.ok(rec, "stored");
    assert.equal(rec.content, "keep this text");
    assert.equal(rec.attachmentsSkipped, 1, "and the bubble says part of it could not be read");
    const purge = at.node.requests.at(-1);
    assert.deepEqual([purge[0], purge[1].map(toHex)], [null, [tid]], "purged from the node, so it is not downloaded again");
    assert.equal(at.node.held.get(r.myHash).size, 0);
});

// ── the ticket trap, on lib/lxmf's path ─────────────────────────────────────

test("a captionless attachment with a ticket is a message, whoever's ticket it is (LXMF-rust 06c40e1)", async () => {
    const r = await recipient();
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    for (const [ticket, field] of [
        [pythonTicket(), [0x05, [["a.png", payload(30, 5)]]]],
        [pythonTicket(), [0x06, ["png", payload(30, 6)]]],
        [WEB_TICKET, [0x07, [0x10, payload(30, 7)]]],
    ]) {
        const p = await lxm(sender, r.myHash, "", new Map([[0x0C, ticket], field]));
        await r.packet(p);
        const rec = byHash(r, S, p.lxmfHash);
        assert.ok(rec, `field 0x0${field[0]} with a ${Array.isArray(ticket) ? "Python" : "web"} ticket is stored`);
        assert.equal(rec.content, "");
        assert.equal(rec.attachments.length, 1);
    }
});

test("a ticket-only message is a delivery notification only with a ticket of ours, the only one ever looked up; one with LXMF's own [expires, ticket] is not filed either, as before the switch (SWITCH_ANSWERS.md)", async () => {
    const r = await recipient();
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const looked = [];
    const realGet = r.self._pendingTickets.get.bind(r.self._pendingTickets);
    r.self._pendingTickets.get = (k) => { looked.push(k); return realGet(k); };
    let proved = null;
    r.self._pendingTickets.set(WEB_TICKET, { contactHash: S, messageId: "m1", onProof: (id) => { proved = id; } });

    // The reference's ticket on an empty message: not ours, never looked up;
    // lib/lxmf hands it over as a message (only the web client's own ticket
    // makes a delivery notification, §9), and the app files no message with
    // no content, no attachment and a ticket: no empty bubble (decided
    // 2026-11-29, as before the switch).
    const reference = await lxm(sender, r.myHash, "", new Map([[0x0C, pythonTicket()]]));
    await r.packet(reference);
    assert.deepEqual(looked, [], "an [expires, ticket] is never a key of ours");
    assert.deepEqual(r.MsgStore.get(S), [], "not filed: no empty bubble");

    // Ours, waiting: it proves the message it was sent with, and is not stored.
    await r.packet(await lxm(sender, r.myHash, "", new Map([[0x0C, WEB_TICKET]])));
    assert.equal(proved, "m1");
    assert.deepEqual(looked, [WEB_TICKET]);
    assert.deepEqual(r.MsgStore.get(S), [], "nothing stored for either");
});

// ── the distro path ─────────────────────────────────────────────────────────

/** _handleDistroBlob for a page holding distro identity `distro`. */
async function distroPage({ device = null, distro = null } = {}) {
    device ??= await Identity.create();
    distro ??= await Identity.create();
    const p = page(device);
    const D = lxmfHash(distro);
    // No key held for a sender (the endpoint lib/lxmf checks signatures with).
    Object.assign(p.self, { _distroBlobs: Promise.resolve(), _endpoint: { known: () => null } });
    installMethods(p.self, { ...recordEnv(), ContactStore: p.ContactStore, console: quiet }, RECORD_METHODS);
    install(p.self, {
        ...IMPORTS, DistroManager: { identity: distro, lxmfDeliveryHash: D }, DistroSeen: p.DistroSeen, Harness: { event() {}, error() {} },
        ContactStore: p.ContactStore, MsgStore: p.MsgStore, ownLxmfDestinationHash: () => lxmfHash(device), console: quiet,
        DISTRO_ATTACHMENT_PLACEHOLDER: PLACEHOLDER,
    }, ["_handleDistroBlob(distroHash, blob)", "async _handleDistroBlobNow(distroHash, blob)"]);
    /** A blob as rfed hands it over: D | encrypted(source | signature | payload). */
    const blob = async (packed) => Buffer.concat([Buffer.from(D, "hex"), await distro.encrypt(Uint8Array.from(packed.subarray(16)))]);
    return { ...p, device, distro, D, blob };
}

test("distro: a captionless photo with a ticket is kept (true); its LXMF hash and bytes are on the record", async () => {
    const d = await distroPage();
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    const photo = payload(100_000, 8);
    for (const ticket of [pythonTicket(), WEB_TICKET]) {
        const p = await lxm(sender, d.D, "", new Map([[0x0C, ticket], [0x05, [["photo.jpg", photo]]]]));
        assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), true);
        const rec = byHash(d, S, p.lxmfHash);
        assert.ok(rec, "stored, by its LXMF hash");
        assert.equal(rec.content, "", "no placeholder: it has an attachment");
        assert.equal((await storedBytes(d, rec.id))[0].sha256, sha(photo));
    }
});

test("distro: a notification for a ticket we are not waiting on keeps nothing, so it answers false; one with LXMF's own [expires, ticket] is not filed either, as before the switch", async () => {
    const d = await distroPage();
    const sender = await Identity.create();
    const looked = [];
    d.self._pendingTickets.get = (k) => { looked.push(k); return undefined; };
    // The reference's ticket on an empty message: never looked up as ours,
    // and, as on the direct path, not filed (decided 2026-11-29, as before
    // the switch): nothing kept, so rfed is not told the web holds it, and
    // not recorded as seen, so a later copy is judged again.
    const p = await lxm(sender, d.D, "", new Map([[0x0C, pythonTicket()]]));
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), false, "not filed: nothing kept");
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), false, "and judged again");
    assert.deepEqual(looked, [], "the reference's ticket is never looked up as ours");
    assert.deepEqual(d.MsgStore.get(lxmfHash(sender)), [], "nothing stored for it");

    const ours = await lxm(sender, d.D, "", new Map([[0x0C, WEB_TICKET]]));
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(ours)), false, "ours, but nothing waits on it: rfed is not told the web holds it");
    // Not recorded as seen: a later copy is judged again, not answered "held".
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(ours)), false);
    assert.deepEqual(looked, [WEB_TICKET, WEB_TICKET]);
    assert.equal(d.MsgStore.get(lxmfHash(sender)).length, 0, "nothing stored for it");
    let proved = null;
    d.self._pendingTickets = new Map([[WEB_TICKET, { contactHash: "x", messageId: "m9", onProof: (id) => { proved = id; } }]]);
    const again = await lxm(sender, d.D, "", new Map([[0x0C, WEB_TICKET]]));
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(again)), true, "its proof was taken");
    assert.equal(proved, "m9");
});

test("distro: a kept message answers true, and so does a later copy of it; a dropped one never does", async () => {
    const d = await distroPage();
    const sender = await Identity.create();
    const p = await lxm(sender, d.D, "hello", new Map());
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), true);
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), true, "already held");
    assert.equal(d.MsgStore.get(lxmfHash(sender)).length, 1);
    assert.equal(await d.self._handleDistroBlob(null, Buffer.alloc(40)), false, "too short");
    const other = await Identity.create();
    const notOurs = Buffer.concat([Buffer.from(lxmfHash(other), "hex"), await other.encrypt(Uint8Array.from(p.subarray(16)))]);
    assert.equal(await d.self._handleDistroBlob(null, notOurs), false, "not for this distro");
});

test("distro: a message with neither text nor an attachment shows iOS's placeholder", async () => {
    const d = await distroPage();
    const sender = await Identity.create();
    const p = await lxm(sender, d.D, "  ", new Map([[0x07, "not an audio pair"]]));
    // 0x07 malformed: no attachment, but something could not be read.
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), true);
    const rec = d.MsgStore.get(lxmfHash(sender))[0];
    assert.equal(rec.attachmentsSkipped, 1, "the bubble says an attachment could not be read");
    const bare = await lxm(sender, d.D, "", new Map([[0xFB, "some.other.type"]]));
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(bare)), true);
    assert.equal(d.MsgStore.get(lxmfHash(sender))[1].content, PLACEHOLDER);
    assert.equal(PLACEHOLDER, "[Attachment not available via the distro address]", "iOS's words");
});

test("distro: a fields map the old msgpack could not decode costs the attachments, never the message", async () => {
    // Android 702e5fb: a stranger's map lost the text for good, and every
    // later copy was deduped as seen. lib/reticulum's msgpack reads the ext
    // as a value: the 0x05 holding it is skipped and counted.
    const d = await distroPage();
    const sender = await Identity.create();
    const packed = await lxmRaw(sender, d.D, "keep this text", Buffer.from([0x81, 0x05, 0xd4, 0x01, 0x00]));
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(packed)), true);
    const [rec] = d.MsgStore.get(lxmfHash(sender));
    assert.equal(rec.content, "keep this text");
    assert.equal(rec.attachmentsSkipped, 1);
});

// ── field keys as the phones read them (RFed SPEC §17.14) ──────────────────

/** A message from `from` to `toHash`, signed, whose fields map is the bytes
 *  `rawFields` as given (keys of any encoding, which no Map packs). */
async function lxmRaw(from, toHash, content, rawFields) {
    const payloadBytes = concat(Uint8Array.of(0x94), msgpack.encode(msgpack.float64(clock += 1)), msgpack.encode(new Uint8Array(0)),
        msgpack.encode(Buffer.from(content)), rawFields);
    const hashed = concat(fromHex(toHash), fromHex(lxmfHash(from)), payloadBytes);
    const hash = sha256(hashed);
    const packed = Buffer.from(concat(hashed.subarray(0, 32), await from.sign(concat(hashed, hash)), payloadBytes));
    packed.lxmfHash = toHex(hash);
    return packed;
}
const UINT64 = (k) => Buffer.from([0xcf, 0, 0, 0, 0, 0, 0, 0, k]);
const FLOAT64 = (k) => { const b = Buffer.alloc(9); b[0] = 0xcb; b.writeDoubleBE(k, 1); return b; };
/** {0x0C: ticket under `ticketKey`, and 0x05: one file under `fileKey` when given}. */
const ticketed = (ticketKey, ticket, fileKey = null, file = null) => Buffer.concat([
    Buffer.from([fileKey ? 0x82 : 0x81]), ticketKey, Buffer.from(msgpack.encode(ticket)),
    ...(fileKey ? [fileKey, Buffer.from(msgpack.encode([["p.jpg", file]]))] : []),
]);

test("the handlers read the ticket and the attachments under an integer key of any width and never under a float key: a uint 64 photo with a ticket is a message, a uint 64 ticket proves, a float 12.0 one is no ticket (direct path and distro path)", async () => {
    const photo = payload(64, 3);
    const paths = [
        ["direct", async () => {
            const r = await recipient();
            return { r, to: r.myHash, deliver: (p) => r.packet(p) };
        }],
        ["distro", async () => {
            const d = await distroPage();
            return { r: d, to: d.D, deliver: async (p) => { await d.self._handleDistroBlob(null, await d.blob(p)); } };
        }],
    ];
    for (const [path, open] of paths) {
        const { r, to, deliver } = await open();
        const sender = await Identity.create();
        const S = lxmfHash(sender);

        const p = await lxmRaw(sender, to, "", ticketed(Buffer.from([0x0C]), WEB_TICKET, UINT64(0x05), photo));
        await deliver(p);
        const rec = byHash(r, S, p.lxmfHash);
        assert.ok(rec, `${path}: a captionless photo under a uint 64 key, ticket or not, is a message`);
        assert.equal(rec.attachments.length, 1, path);
        assert.equal((await storedBytes(r, rec.id))[0].sha256, sha(photo), path);

        const looked = [];
        let proved = null;
        r.self._pendingTickets = new Map([[WEB_TICKET, { contactHash: S, messageId: "m1", onProof: (id) => { proved = id; } }]]);
        const realGet = r.self._pendingTickets.get.bind(r.self._pendingTickets);
        r.self._pendingTickets.get = (k) => { looked.push(k); return realGet(k); };
        await deliver(await lxmRaw(sender, to, "", ticketed(FLOAT64(0x0C), WEB_TICKET)));
        assert.deepEqual([looked, proved], [[], null], `${path}: a ticket under float 12.0 is no ticket, never looked up`);
        await deliver(await lxmRaw(sender, to, "", ticketed(UINT64(0x0C), WEB_TICKET)));
        assert.deepEqual([looked, proved], [[WEB_TICKET], "m1"], `${path}: one under a uint 64 key proves the message it was sent with`);
    }
});

// ── §17.11 sent-copies ──────────────────────────────────────────────────────

const OTHER_DEVICE = "fedcba9876543210fedcba9876543210";
const R = "0123456789abcdef0123456789abcdef";
const sentMarker = (extra = []) => new Map([[0xFB, "rfed.distro.sent"], [0xFC, R], [0xFD, OTHER_DEVICE], ...extra]);

test("a sibling's captionless photo arrives as its text-only copy: iOS's placeholder, not an empty bubble", async () => {
    const d = await distroPage();
    const p = await lxm(d.distro, d.D, "", sentMarker());
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), true);
    const [rec] = d.MsgStore.get(R);
    assert.equal(rec.dir, "out");
    assert.equal(rec.content, PLACEHOLDER, "iOS ChatRepository.swift handleDistroSentCopy");
    const withText = await lxm(d.distro, d.D, "with a caption", sentMarker());
    await d.self._handleDistroBlob(null, await d.blob(withText));
    assert.equal(d.MsgStore.get(R)[1].content, "with a caption");
});

test("a sent-copy that does carry an attachment keeps it (the spec's copies are text only, but none is thrown away)", async () => {
    const d = await distroPage();
    const file = payload(500, 9);
    const p = await lxm(d.distro, d.D, "", sentMarker([[0x05, [["x.png", file]]]]));
    assert.equal(await d.self._handleDistroBlob(null, await d.blob(p)), true);
    const [rec] = d.MsgStore.get(R);
    assert.equal(rec.content, "");
    assert.equal((await storedBytes(d, rec.id))[0].sha256, sha(file));
});

// ── groups ──────────────────────────────────────────────────────────────────

test("a group message keeps its attachments; a captionless one is no longer \"(empty)\"", async () => {
    const me = await Identity.create();
    const p = page(me);
    const G = "9".repeat(32);
    p.groups.set(G, { groupId: G, groupName: "G", members: new Map(), lastActivity: 0 });
    const sender = await Identity.create();
    const S = lxmfHash(sender);
    p.ContactStore.keep(S);
    const photo = payload(800, 4);
    const fields = new Map([[GROUP_FIELDS.GROUP_ID, G], [0x05, [["g.png", photo]]]]);
    // The app's record of it as lib/lxmf hands it over (the sender's key not held).
    const m = await recordOf(await lxm(sender, lxmfHash(me), "", fields));
    p.self._handleGroupMessage(m, S, "", m.groupInfo);
    const [rec] = p.GroupMsgStore.get(G);
    assert.equal(rec.content, "");
    assert.equal(rec.lxmfHash, m.hash.toString("hex"));
    assert.equal((await storedBytes(p, rec.id))[0].sha256, sha(photo));

    const mb = await recordOf(await lxm(sender, lxmfHash(me), "", new Map([[GROUP_FIELDS.GROUP_ID, G]])));
    p.self._handleGroupMessage(mb, S, "", mb.groupInfo);
    assert.equal(p.GroupMsgStore.get(G)[1].content, "(empty)", "nothing at all is still \"(empty)\"");
});
