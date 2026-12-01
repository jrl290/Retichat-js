/**
 * REGRESSION GUARD — a DM and its propagated copy are one LXMF message, and
 * a recipient that gets both keeps one.
 *
 * James, 2026-09-24: "please make sure that duplicate messages are able to be
 * deduped". Until then:
 *   - LXMessage.pack() stamped Date.now() on every call, ignoring the
 *     message's own timestamp (LXMessage.py pack() keeps it);
 *   - _propagateMessage built the propagated copy with a new timestamp and a
 *     new ticket, so it was a different message with a different hash;
 *   - the receive path had no duplicate check by message hash, and the
 *     propagated fetch emitted messages with no hash at all.
 * A recipient that got the direct message and then fetched the copy from the
 * node showed it twice. LXMF keeps one (LXMRouter.py has_message, LXMF-rust
 * lxmf_delivery); the copy Android and iOS now build (LXMF-rust
 * propagated_copy) keeps the hash, and so does this client's.
 *
 * The app's part, the real shipped method bodies from app.js: the direct
 * message's timestamp, ticket and hash kept on its record (_sendPacket), the
 * propagated copy built from them, after a reload or a Distro import too
 * (_propagateMessage, _packDM, _signerFor), a group envelope's copy the same
 * message (_sendGroupEnvelope, _deliverGroupEnvelope), a delivery
 * notification for the copy proving the record (_onDeliveryNotification),
 * and the seen hashes kept across a reload (lxmfStore, "lxmf_seen"). The
 * receiving runs lib/lxmf's clients on endpoints joined in process
 * (lxmf-tests/helpers.js); packing one message the same way twice, and the
 * hash a receiver computes, are lib/lxmf's (its vectors), and its dedupe is
 * lxmf-tests/client.test.js §7.4's too.
 *
 * Run: node --test lxmf_dedupe.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Medium, addClient, addNode, introduce } from "./lxmf-tests/helpers.js";
import { Identity } from "./lib/reticulum/index.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import {
    Field, KEPT, DELIVERY_LIMIT_BYTES, packMessage, readMessage, newNotificationTicket, notificationTicketOf, lxmfData, transientIdOf, reactionField,
    withStamp,
} from "./lib/lxmf/index.js";
import { addressHexOf } from "./lib/hashes.js";
import { readReaction, setAttachmentFields } from "./lib/message_fields.js";
import { applyToFields as applyDisplayName, ABSENT } from "./lib/display_name.js";
import { applyGroupFields } from "./lib/retichat_field.js";
import { GroupDeliveryEvidence } from "./lib/group_fallback.js";
import { formatSize } from "./lib/attachment_limits.js";
import { SendTransfers, propagationFailure } from "./lib/send_progress.js";
import { asLibraryRatchetStore, asStockRatchetFile } from "./lib/ratchet_store.js";
import { build, constValue, fn, install, installMethods, memoryStorage, until, events, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
const hex = (b) => Buffer.from(b).toString("hex");
const Harness = { recordInbound() {}, event() {}, error() {} };
const quiet = { log() {}, warn() {}, error() {} };

/** Pin Date.now() while `fn` runs, to the end of what it returns. */
function at(ms, fn) {
    const realNow = Date.now;
    Date.now = () => ms;
    let result;
    try { result = fn(); } catch (e) { Date.now = realNow; throw e; }
    if (!(result instanceof Promise)) { Date.now = realNow; return result; }
    return result.finally(() => { Date.now = realNow; });
}

// ── the propagated copy is the direct message ───────────────────────────────

/**
 * lib/lxmf's client as app.js uses it to send: every message it is given, and
 * how. No cost is asked here (LXMF_BEHAVIOUR.md §8.4), so a send's `ready`
 * gives its message, with no stamp, a microtask later, as lib/lxmf does.
 */
function sendingClient() {
    const sent = [];
    const outgoing = (message) => ({
        on() {}, once() {}, uploading: false, state: "queued", stampCost: null, message,
        ready: new Promise((resolve) => queueMicrotask(() => resolve(message))),
    });
    return { sent, client: { addressHex: null, send: (message, { method }) => { sent.push({ message, method }); return outgoing(message); } } };
}

/** The real _sendPacket, _propagateMessage, _packDM and _signerFor over the real MsgStore on `storage`, sending as `me`. */
function makeSender({ storage, me }) {
    const MsgStore = build("MsgStore", { sGet: storage.sGet, sSet: storage.sSet, Harness, Date });
    const { sent, client } = sendingClient();
    const env = {
        MsgStore, Harness, Buffer, IdMgr: { id: me },
        ContactStore: { setReachable() {} }, console: quiet,
        Field, applyDisplayName, setAttachmentFields, packMessage, fromHex, toHex, withStamp, newNotificationTicket, DELIVERY_LIMIT_BYTES, formatSize,
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"), propagationFailure,
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
    };
    const self = {
        ownHash: lxmfHash(me),
        _onMsg: [],
        _pendingTickets: new Map(),
        _liveSends: new Set(), // the sends this session made (LXMF_BEHAVIOUR.md §11.1)
        _sendTransfers: new SendTransfers(),
        _propagationCopies: new Map(), // the copies being made ready, which a direct proof cancels
        _stampingSends: new Map(), // the DMs whose stamp lib/lxmf is making (§8.4)
        _cfg: { propagationNodeHash: "b".repeat(32) },
        _lxmf: client,
        sendingIdentity: () => ({ identity: me, hash: lxmfHash(me), isDistro: false }),
        _decideMessageName: () => ABSENT,
        _attachmentFieldNow: () => null,
        _attachmentField: async () => null,
        _propagationLimits: () => null,
        _propagationFailed: () => assert.fail("the copy fails nowhere here"),
        _rememberLxmfKey: async () => {},
        _followTransfer() {},
        _dmPacketLost() {},
    };
    install(self, env, [
        "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "async _propagateMessage(contact, outMsg)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_signerFor(srcHash)",
        "_followStamp(outgoing, contactHash, messageId)",
    ]);
    const direct = () => sent.filter((s) => s.method !== "propagated").map((s) => s.message);
    const copies = () => sent.filter((s) => s.method === "propagated").map((s) => s.message);
    return { self, MsgStore, sent, direct, copies };
}

const contactOf = (peer) => ({ destHash: lxmfHash(peer), publicKey: toHex(peer.publicKey), isDistro: false });
const outRecord = (MsgStore, contact, me, content) =>
    MsgStore.add(contact.destHash, { dir: "out", content, status: "sending", srcHash: lxmfHash(me), destHash: contact.destHash });

test("the propagated copy is the direct message, with its hash, even after a reload; the hash kept is the one the recipient computes", async () => {
    const me = await Identity.create();
    const peer = await Identity.create();
    const contact = contactOf(peer);
    const storage = memoryStorage();

    const before = makeSender({ storage, me });
    const record = outRecord(before.MsgStore, contact, me, "hello once");
    await at(1_790_000_000_000, () => before.self._sendPacket(contact.destHash, contact.publicKey, "hello once", record.id, () => {}, () => {}));
    assert.equal(before.direct().length, 1);
    const persisted = before.MsgStore.get(contact.destHash)[0];
    assert.equal(persisted.lxmfTimestamp, 1_790_000_000, "the direct message's timestamp is persisted");
    assert.match(persisted.lxmfTicket, /^[0-9a-f]{16}$/, "and its ticket");
    const [direct] = before.direct();
    assert.equal(persisted.lxmfHash, (await readMessage(direct.packed)).hashHex, "and its hash, the one the recipient computes");

    // The copy is parked and the tab reloads: a fresh client over the same storage.
    // A minute later: the copy must not take the clock's word for its timestamp.
    const after = makeSender({ storage, me });
    await at(1_790_000_060_000, () => after.self._propagateMessage(contact, persisted));
    assert.equal(after.copies().length, 1);
    const [copy] = after.copies();
    assert.equal(copy.hashHex, direct.hashHex, "one message, one hash");
    assert.equal(notificationTicketOf(copy.fields), notificationTicketOf(direct.fields), "the direct ticket, so its delivery notification proves the record");
    assert.ok(Buffer.from(copy.packed).equals(Buffer.from(direct.packed)), "byte for byte the direct message");
});

test("a copy parked across a distro import is still signed as the direct message was", async () => {
    // Direct as the device; before the parked copy goes, a distro is loaded
    // and becomes the sender. The copy keeps the device's signature, so the
    // same hash: the source is part of it.
    const me = await Identity.create();
    const distro = await Identity.create();
    const peer = await Identity.create();
    const contact = contactOf(peer);
    const storage = memoryStorage();
    const before = makeSender({ storage, me });
    const record = outRecord(before.MsgStore, contact, me, "as the device");
    await before.self._sendPacket(contact.destHash, contact.publicKey, "as the device", record.id, () => {}, () => {});
    const after = makeSender({ storage, me });
    after.self.sendingIdentity = () => ({ identity: distro, hash: lxmfHash(distro), isDistro: true });
    await after.self._propagateMessage(contact, after.MsgStore.get(contact.destHash)[0]);
    assert.equal(after.copies()[0].hashHex, before.direct()[0].hashHex, "signed by the device, one hash");
    assert.equal(after.copies()[0].sourceHashHex, lxmfHash(me));
});

test("a record never sent direct gets a message of its own, ticket and all", async () => {
    const me = await Identity.create();
    const peer = await Identity.create();
    const contact = contactOf(peer);
    const c = makeSender({ storage: memoryStorage(), me });
    const record = outRecord(c.MsgStore, contact, me, "same words");
    await c.self._sendPacket(contact.destHash, contact.publicKey, "same words", record.id, () => {}, () => {});
    // A distro address is never sent direct: its record has none of them.
    c.MsgStore.update(contact.destHash, record.id, { lxmfTimestamp: undefined, lxmfTicket: undefined, lxmfHash: undefined });
    const bare = c.MsgStore.get(contact.destHash)[0];
    assert.equal("lxmfTimestamp" in bare || "lxmfTicket" in bare || "lxmfHash" in bare, false);

    await at(Date.now() + 1000, () => c.self._propagateMessage(contact, bare));
    assert.equal(c.copies().length, 1);
    assert.match(notificationTicketOf(c.copies()[0].fields), /^[0-9a-f]{16}$/, "a ticket as before");
    assert.notEqual(notificationTicketOf(c.copies()[0].fields), notificationTicketOf(c.direct()[0].fields));
    assert.notEqual(c.copies()[0].hashHex, c.direct()[0].hashHex);
    assert.equal(c.MsgStore.get(contact.destHash)[0].lxmfHash, c.copies()[0].hashHex, "and its hash is kept");
});

test("a delivery notification for the propagated copy proves the record: it carries the direct ticket", async () => {
    const me = await Identity.create();
    const peer = await Identity.create();
    const contact = contactOf(peer);
    const s = makeSender({ storage: memoryStorage(), me });
    const record = outRecord(s.MsgStore, contact, me, "prove me");
    await s.self._sendPacket(contact.destHash, contact.publicKey, "prove me", record.id,
        (id) => s.MsgStore.updateStatus(contact.destHash, id, "proved"), () => {});
    await s.self._propagateMessage(contact, s.MsgStore.get(contact.destHash)[0]);
    const ticket = notificationTicketOf(s.copies()[0].fields);

    // The peer got the copy and answers with its ticket and no content; the
    // notification lib/lxmf recognised is matched to the pending direct attempt.
    install(s.self, { MsgStore: s.MsgStore, notificationTicketOf, readReaction, toHex, console: quiet }, ["_onDeliveryNotification({ message })"]);
    const notification = await packMessage({ source: peer, destinationHash: fromHex(lxmfHash(me)), sourceHash: fromHex(contact.destHash),
        timestamp: Date.now() / 1000, fields: new Map([[Field.TICKET, ticket]]) });
    s.self._onDeliveryNotification({ message: notification });
    assert.equal(s.MsgStore.get(contact.destHash)[0].status, "proved");
});

// ── the group fallback uploads the direct envelope ─────────────────────────

test("the group propagation fallback uploads the exact direct envelope, so the same hash", async () => {
    const me = await Identity.create();
    const member = await Identity.create();
    const memberHash = lxmfHash(member);
    const contact = { destHash: memberHash, publicKey: toHex(member.publicKey) };
    const { sent, client } = sendingClient();
    client.addressHex = lxmfHash(me);
    let fallback = null;
    const scheduled = events();
    const self = {
        _lxmf: client,
        _decideMessageName: () => ABSENT,
        _rememberLxmfKey: async () => {},
        _groupFallbacks: { schedule: (key, ms, fn) => { fallback = fn; scheduled.notify(); return true; }, prove() {} },
    };
    installMethods(self, {
        ContactStore: { get: () => contact, keep: () => contact }, IdMgr: { id: me }, Buffer, console: quiet, crypto: globalThis.crypto,
        applyDisplayName, applyGroupFields, Field, reactionField, packMessage, fromHex, GroupDeliveryEvidence, Date,
        NameLedgerStore: { recordDelivered() {} },
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // an envelope's "failed" listener reads it
    }, [
        "async _sendGroupEnvelope(memberHash, content, fields, signer = null, onSubmitted = null, { at = null, name = null, onPacked = null, onGoing = null } = {})",
        "_deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null)",
    ]);
    self._sendGroupEnvelope(memberHash, "group words", { groupId: "9".repeat(32), groupSender: lxmfHash(me) });
    // The envelope is packed (WebCrypto) and goes direct; its fallback is scheduled then.
    await until(scheduled.watch, () => fallback, "the group fallback scheduled");
    fallback(); // no direct proof within the fallback window
    assert.deepEqual(sent.map((s) => s.method), ["direct", "propagated"]);
    assert.ok(Buffer.from(sent[1].message.packed).equals(Buffer.from(sent[0].message.packed)), "the same bytes go both ways");
    assert.equal(sent[1].message.hashHex, sent[0].message.hashHex);
});

// ── the recipient keeps one ─────────────────────────────────────────────────

/** app.js's lxmfStore over `storage` (the ratchets are ratchets_app's, so a store that holds none). */
function appStore(storage) {
    const OwnRatchets = { store: () => ({ load: () => null, save: () => true }) };
    return fn("lxmfStore", "ownDest", { sGet: storage.sGet, sSet: storage.sSet, OwnRatchets, asLibraryRatchetStore, asStockRatchetFile, toHex, fromHex })("");
}

/** Alice, and Bob on app.js's lxmfStore over `storage`, with a propagation node each knows. */
async function recipient({ storage = memoryStorage(), medium = new Medium(), alice = null, bobIdentity = null } = {}) {
    const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
    alice ??= await addClient(medium, "alice");
    const bob = await addClient(medium, "bob", { store: appStore(storage), ...(bobIdentity ? { identity: bobIdentity } : {}) });
    await introduce(alice, bob);
    await bob.client.setPropagationNode(node.dest.hash);
    await bob.endpoint.remember({ publicKey: node.identity.publicKey, name: "lxmf.propagation" });
    const got = [];
    bob.client.on("message", (event) => got.push(Buffer.from(event.message.content).toString()));
    const run = async (promise) => { await medium.advance(5); return promise; };
    return {
        medium, node, alice, bob, got, storage,
        compose: (content, timestamp = null) => alice.client.compose({ to: bob.client.address, content, notify: false, ...(timestamp ? { timestamp } : {}) }),
        direct: async (message, method) => { const o = alice.client.send(message, { method }); await medium.advance(5); return o; },
        /** Left on the propagation node, encrypted to Bob. */
        leaveOnNode: async (message) => {
            const data = await lxmfData(message, bob.identity);
            const to = toHex(data.subarray(0, 16));
            if (!node.held.has(to)) node.held.set(to, new Map());
            node.held.get(to).set(toHex(await transientIdOf(data)), data);
        },
        fetch: () => run(bob.client.fetch()),
    };
}

for (const method of ["opportunistic", "direct"]) {
    test(`a message received direct (${method}) and then fetched from the node is handed on once`, async () => {
        const r = await recipient();
        const message = await r.compose("only once");
        assert.equal((await r.direct(message, method)).state, "delivered");
        await r.leaveOnNode(message);
        assert.deepEqual(await r.fetch(), { listed: 1, downloaded: 1, purged: 1 }, "the copy is still downloaded and purged from the node");
        assert.deepEqual(r.got, ["only once"]);
    });
}

test("a copy fetched first keeps the later direct arrival out", async () => {
    const r = await recipient();
    const message = await r.compose("fetched first");
    await r.leaveOnNode(message);
    await r.fetch();
    await r.direct(message, "direct");
    assert.deepEqual(r.got, ["fetched first"]);
});

test("two different messages are both handed on, even with the same words", async () => {
    const r = await recipient();
    const first = await r.compose("same words", 1_790_100_000);
    const second = await r.compose("same words", 1_790_100_000.001);
    assert.notEqual(first.hashHex, second.hashHex);
    await r.direct(first, "direct");
    await r.leaveOnNode(second);
    await r.fetch();
    assert.deepEqual(r.got, ["same words", "same words"]);
});

test("the seen hashes survive a reload: lxmfStore keeps them in \"lxmf_seen\"", async () => {
    const storage = memoryStorage();
    const medium = new Medium();
    const before = await recipient({ storage, medium });
    const message = await before.compose("before the reload");
    await before.direct(message, "direct");
    assert.deepEqual(before.got, ["before the reload"]);
    assert.ok(storage.sGet("lxmf_seen").includes(message.hashHex), "kept as before the switch: a list of hex, newest last");

    const after = await recipient({ storage, medium, alice: before.alice, bobIdentity: before.bob.identity });
    await after.leaveOnNode(message);
    await after.fetch();
    assert.deepEqual(after.got, [], "the copy still on the node is not a new message");
});

test("the seen hashes are bounded: the oldest go first", async () => {
    assert.equal(KEPT, 2000);
    const storage = memoryStorage();
    const hashes = Array.from({ length: KEPT + 1 }, (_, i) => i.toString(16).padStart(64, "0"));
    // A stored list over the limit (an older build) is read to its newest 2,000.
    storage.sSet("lxmf_seen", hashes);
    const r = await recipient({ storage });
    assert.equal(r.bob.client.seen.has(hashes[0]), false, "the oldest was dropped on load");
    assert.equal(r.bob.client.seen.has(hashes.at(-1)), true, "the newest is still known");
    const message = await r.compose("one more");
    await r.direct(message, "direct");
    const stored = storage.sGet("lxmf_seen");
    assert.equal(stored.length, KEPT);
    assert.equal(stored.includes(hashes[1]), false, "and the next oldest when one more was recorded");
    assert.equal(stored.at(-1), message.hashHex);
});
