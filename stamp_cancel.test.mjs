/**
 * WHILE A STAMP IS MADE: ITS TIME AND CANCEL — LXMF_BEHAVIOUR.md §8.5 (James,
 * 2026-11-30).
 *
 * A message that waits for a stamp of work shows it, with the time and a
 * Cancel. Cancel stops every stamp the message waits for, and any asked for
 * it later; nothing that waited for one is sent, and the message says "its
 * stamp was cancelled" (STAMP_CANCELLED). The browser covers a DM's direct
 * send, the 5-second reveal and a channel post. These run app.js's own
 * methods (_stampWaitBegins, _stampWorkStarted, _stampWaitEnds,
 * _showStamping, stampShown, cancelStamp, stopStampsFor, and the sends they
 * follow: _dispatchMessage, _sendPacket, _propagateMessage,
 * _deliverGroupEnvelope) over lib/lxmf's own clients, which make the stamps
 * they are asked for real (lib/lxmf's StampMaker, on this thread): a
 * recipient's (§8.4), asked in its announce, and a propagation node's
 * (§8.3), asked in the node's (lxmf-tests/helpers.js addNode). A stamp of
 * cost 40 is never made in a test's time, so it is there to be cancelled;
 * every test stops each stamp it starts.
 *
 *   1. A Group post to members who ask stamps: Cancel stops every
 *      envelope's stamp, being made or waiting its turn, and one asked only
 *      later (a member whose key came late); no member is sent the post,
 *      which ends failed, saying its stamp was cancelled.
 *   2. A DM's propagated copy waiting for the node's stamp: Cancel stops it
 *      and, with no direct send open, the message fails, saying so, and
 *      nothing is uploaded; a copy stopped by the direct send's proof leaves
 *      the message delivered.
 *   3. Deleting the conversation (stopStampsFor) stops the copy's stamp too.
 *   4. stampShown: the cost, the average once measured, when the work
 *      started (null while the stamp waits its turn), and null for a
 *      message that waits for none.
 *   5. A contact added with its key and never heard asks for its stamp only
 *      in the announce that brings the route to it: the DM gets it then, and
 *      keeps it for its propagated copy; above the max stamp setting the DM
 *      fails, saying so, and no copy goes.
 *
 * While a stamp is being made the medium cannot settle (lib/lxmf counts the
 * work as its own), so what follows a stamp is looked for as it comes.
 *
 * Run: node --test stamp_cancel.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { msgpack } from "./lib/reticulum/index.js";
import { toHex } from "./lib/reticulum/bytes.js";
import { SendTransfers } from "./lib/send_progress.js";
import { Medium, addClient, addNode, introduce } from "./lxmf-tests/helpers.js";
import { appImports, constValue, installMethods, failOnSilentThrows } from "./test_app_source.mjs";
import { groupClient, settle, quiet } from "./test_group_net.mjs";

failOnSilentThrows();

const IMPORTS = await appImports();
const STAMP_CANCELLED = constValue("STAMP_CANCELLED");
/** A stamp no test waits out: there to be cancelled. */
const DEAR = 40;

/** `check()` once it holds, looked at between turns of real time; a failure naming `what` after `ms` (a failure
 *  bound only: the condition is the event waited for). */
async function until(check, what, ms = 30_000) {
    for (const started = Date.now(); Date.now() - started < ms;) {
        const value = check();
        if (value) return value;
        await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.fail(`not within ${ms / 1000} s: ${what}`);
}

/** `promise`, or a failure naming `what` after `ms`. */
function within(promise, what, ms = 30_000) {
    let timer;
    const bound = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`not within ${ms / 1000} s: ${what}`)), ms); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
}

/** The delivery announce of client `side` (lib/lxmf), asking a stamp of `cost` (§4.1, §8.4). */
const asks = (side, cost) => side.delivery.announce(msgpack.encode([null, cost, []]));

/**
 * test_group_net.mjs's client `u` sending through `lxmf` (a lib/lxmf client, which makes the stamps it is asked) on
 * `endpoint`, with app.js's §8.5 methods and the sends they follow compiled onto it. The page's timers (the
 * propagated copy's delay, the send ceiling, a group envelope's fallback) never fire here: a test starts a copy itself.
 */
function stamping(u, lxmf, endpoint, { propagationNodeHash = null } = {}) {
    Object.assign(u.self, {
        _lxmf: lxmf, _endpoint: endpoint,
        _stampWaits: new Map(), _stampsCancelled: new Set(), _stampingNow: new Map(), _postEnvelopes: new Map(),
        _pendingTimeouts: new Map(), _propagationCopies: new Map(), _sendTransfers: new SendTransfers(), _onSendProgress: [],
        _cfg: { propagationNodeHash }, _attachmentFieldNow: () => null, _attachmentField: async () => null,
    });
    const env = {
        ...IMPORTS, STAMP_CANCELLED, MsgStore: u.MsgStore, GroupMsgStore: u.GroupMsgStore, GroupStore: u.GroupStore, ContactStore: u.ContactStore,
        NameLedgerStore: u.NameLedgerStore, Harness: u.Harness, console: quiet, Date, crypto: globalThis.crypto,
        IdMgr: { has: true, id: u.me, pubKey: u.pubKey, hash: u.me.hashHex }, DistroManager: u.DistroManager, OwnNames: { message: u.name },
        setTimeout: () => 0, clearTimeout() {},
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
    };
    installMethods(u.self, env, [
        "stopStampsFor(contactHash, why)", "stampShown(messageId)", "cancelStamp(messageId)",
        "_stampWaitBegins(conversationHash, messageId, key, { cost, kind, cancel, maker })", "_stampWorkStarted(messageId, key, at)",
        "_stampWaitEnds(messageId, key)", "_countStamping(conversationHash, messageId, on)", "_showStamping(outgoing, conversationHash, messageId)",
        "async _dispatchMessage(contact, outMsg)", "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "_followStamp(outgoing, contactHash, messageId)", "_followTransfer(outgoing, convHash, msgId, leg)",
        "async _propagateMessage(contact, outMsg)", "async _sentHashFor(contact, outMsg)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_recordNameDelivered(contactHash, msgId)", "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
        "_propagationFailed(contactHash, msgId, why)", "_dmPacketLost(contactHash, messageId, error)",
        "_deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null)",
    ]);
    return u;
}

/**
 * A device (test_group_net.mjs's client, its stores and methods) whose DMs go through a lib/lxmf client on a medium
 * of their own, with a peer and a propagation node asking stamps of `nodeCost` (cost less flexibility 0); the peer
 * asks `peerCost` (null: none). Everything announced and settled before any stamp is asked; with `heard` false the
 * device has only the peer's key, as from a QR code.
 */
async function dmDevice({ nodeCost = DEAR, peerCost = null, heard = true } = {}) {
    const u = await groupClient({ name: "You" });
    const medium = new Medium();
    const me = await addClient(medium, "me", { identity: u.me });
    const peer = await addClient(medium, "peer");
    const node = await addNode(medium, { stampCost: nodeCost, flexibility: 0 });
    if (heard) await introduce(me, peer);
    else await me.endpoint.remember({ publicKey: peer.identity.publicKey, name: "lxmf.delivery" });
    await me.client.setPropagationNode(node.dest.hash);
    await me.endpoint.remember({ publicKey: node.identity.publicKey, name: "lxmf.propagation" });
    await node.announce();
    if (peerCost !== null) await asks(peer.client, peerCost);
    await medium.settle();
    stamping(u, me.client, me.endpoint, { propagationNodeHash: toHex(node.dest.hash) });
    u.know(peer.identity);
    await settle();
    const P = peer.client.addressHex;
    if (peerCost !== null) assert.equal(me.client.costAskedBy(P), peerCost, "(fixture) the peer's stamp cost heard");
    assert.equal(me.client.node?.stampCost, nodeCost, "(fixture) the node's stamp cost heard");
    return { u, medium, me, peer, node, P, contact: () => u.ContactStore.get(P) };
}

/** The record of message `id` in conversation `P` of device `d`. */
const recordOf = (d, id) => d.u.MsgStore.get(d.P).find((m) => m.id === id);

test("a Group post's stamps: Cancel stops every envelope's, the one being made and the one waiting its turn, and one asked only later; no member is sent it, and it fails, saying its stamp was cancelled", async () => {
    // Three accepted members, each asking a stamp of work: A's and B's keys are held, so their envelopes go to
    // lib/lxmf at once (A's stamp made first, B's waiting its turn); C's key comes only after the Cancel (its path
    // came late), so its envelope, and its stamp, are asked then.
    const u = await groupClient({ name: "You" });
    stamping(u, u.lxmf, u.endpoint);
    const [A, B, C] = await Promise.all(["Ay", "Bee", "Cee"].map((name) => groupClient({ name })));
    for (const m of [A, B, C]) await asks(m.lxmf, DEAR);
    await settle();
    assert.deepEqual([A, B, C].map((m) => u.lxmf.costAskedBy(m.own)), [DEAR, DEAR, DEAR], "(fixture) each member asks a stamp");
    u.know(A).know(B).reachable(A.own, B.own);
    await settle();
    const gid = u.GroupStore.create("Gee", [A.own, B.own, C.own]).groupId;
    for (const m of [A, B, C]) u.GroupStore.updateMember(gid, m.own, "accepted");
    // Each envelope handed to lib/lxmf, with the stamp it was asked as it was handed on.
    const sends = [];
    const handOn = u.lxmf.send.bind(u.lxmf);
    u.lxmf.send = (message, options) => {
        const outgoing = handOn(message, options);
        sends.push({ to: toHex(message.destinationHash), asked: outgoing.stamping?.cost ?? null, outgoing });
        return outgoing;
    };

    const posting = u.self.sendGroupMessage(gid, "a post that waits for its stamps");
    const post = u.GroupMsgStore.get(gid).find((m) => m.dir === "out");
    await until(() => u.self._stampWaits.get(post.id)?.waits.size === 2, "the post waits for A's and B's envelopes' stamps");
    await until(() => u.self.stampShown(post.id)?.started, "the work on the first stamp started");
    assert.equal(u.self.stampShown(post.id).cost, DEAR);
    assert.equal(u.lxmf.stamps.pending, 2, "one stamp being made, one waiting its turn");

    assert.equal(sends.length, 2, "(fixture) A's and B's envelopes handed on; C's waits for its key");
    assert.equal(u.self.cancelStamp(post.id), true);
    await until(() => u.lxmf.stamps.pending === 0, "both stamps' work stopped");
    assert.equal(u.GroupMsgStore.get(gid).find((m) => m.id === post.id).sendError, STAMP_CANCELLED, "the post says its stamp was cancelled");

    // C's key arrives: its envelope goes to lib/lxmf, which asks its stamp, and that stops at once too.
    u.know(C).reachable(C.own);
    const result = await within(posting, "the post's fan-out over");
    assert.equal(result.id, post.id);
    // A's and B's are handed on in whichever order their packing ends; C's only after the Cancel.
    const outcome = (e) => [e.to, e.asked, e.outgoing.state, e.outgoing.error?.code, e.outgoing.error?.message];
    const stopped = (m) => [m.own, DEAR, "failed", "cancelled", STAMP_CANCELLED];
    assert.equal(sends.length, 3);
    assert.deepEqual(sends.slice(0, 2).map(outcome).sort(), [A, B].map(stopped).sort(),
        "A's and B's envelopes asked their stamps, and were stopped as cancelled by the user");
    assert.deepEqual(outcome(sends[2]), stopped(C), "C's asked its stamp only after the Cancel, and was stopped at once");
    assert.equal(u.lxmf.stamps.pending, 0, "C's stamp stopped as it was asked");
    const kept = u.GroupMsgStore.get(gid).find((m) => m.id === post.id);
    assert.deepEqual([kept.status, kept.sendError], ["failed", STAMP_CANCELLED], "not sent, saying its stamp was cancelled");
    assert.equal(u.self.stampShown(post.id), null, "it waits for no stamp any more");
    assert.equal(u.self._stampWaits.has(post.id), false);
    await settle();
    assert.deepEqual([A, B, C].map((m) => m.emitted.length), [0, 0, 0], "no member was sent it");
});

test("a DM's propagated copy waiting for the node's stamp: Cancel stops it, and with no direct send open the message fails, saying its stamp was cancelled; nothing is uploaded", async () => {
    const d = await dmDevice();
    // A DM whose direct send went with no stamp (lxmfStamp ""), now with nothing open but its propagated copy.
    const record = d.u.MsgStore.add(d.P, { dir: "out", content: "through the node", status: "sending", srcHash: d.u.own, lxmfStamp: "", destHash: d.P });
    void d.u.self._propagateMessage(d.contact(), record);
    await until(() => d.u.self.stampShown(record.id), "the copy waits for the node's stamp");
    assert.equal(d.u.self.stampShown(record.id).cost, DEAR);
    const copy = d.u.self._propagationCopies.get(record.id);
    assert.equal(copy.stamping?.for, "node");

    assert.equal(d.u.self.cancelStamp(record.id), true);
    await until(() => recordOf(d, record.id)?.status === "failed", "the message failed");
    assert.equal(recordOf(d, record.id).sendError, STAMP_CANCELLED, "saying its stamp was cancelled");
    assert.deepEqual([copy.state, copy.error?.code, copy.error?.message], ["failed", "cancelled", STAMP_CANCELLED]);
    assert.equal(d.me.client.nodeStamps.pending, 0, "the node stamp's work stopped");
    assert.equal(d.u.self.stampShown(record.id), null);
    await d.medium.settle();
    assert.equal(d.node.uploads.length, 0, "nothing was uploaded");
});

test("a DM's propagated copy stopped by its direct send's proof (\"the message was delivered directly\") leaves the message delivered", async () => {
    // The peer asks no stamp, so the direct send goes at once; its proof is held back until the propagated copy (the
    // fallback, started here as its timer would) waits for the node's stamp; then the proof stops the copy.
    const d = await dmDevice();
    const held = [];
    let holding = true;
    d.medium.drop = (from, raw) => {
        if (!holding || from.name !== "peer") return false;
        held.push(raw.slice());
        return true;
    };
    const record = d.u.MsgStore.add(d.P, { dir: "out", content: "delivered directly in the end", status: "queued", destHash: d.P });
    void d.u.self._dispatchMessage(d.contact(), record);
    await until(() => held.length > 0 && recordOf(d, record.id)?.status === "sending", "the direct send gone, its proof held back");
    void d.u.self._propagateMessage(d.contact(), recordOf(d, record.id));
    await until(() => d.u.self.stampShown(record.id), "the copy waits for the node's stamp");
    const copy = d.u.self._propagationCopies.get(record.id);

    holding = false;
    for (const raw of held.splice(0)) for (const side of d.medium.sides) if (side.name !== "peer") queueMicrotask(() => side.sink.receive(raw.slice()));
    await until(() => recordOf(d, record.id)?.status === "proved", "the direct proof taken");
    await until(() => copy.state === "failed", "the copy stopped");
    assert.deepEqual([copy.error?.code, copy.error?.message], ["cancelled", "the message was delivered directly"]);
    const kept = recordOf(d, record.id);
    assert.deepEqual([kept.status, kept.sendError ?? null], ["proved", null], "delivered: the copy's stop changes nothing");
    assert.equal(d.me.client.nodeStamps.pending, 0, "the node stamp's work stopped");
    assert.equal(d.u.self.stampShown(record.id), null);
    await d.medium.settle();
    assert.equal(d.node.uploads.length, 0, "nothing was uploaded");
});

test("deleting a conversation (stopStampsFor) stops its propagated copy's stamp too, and nothing is uploaded", async () => {
    const d = await dmDevice();
    const record = d.u.MsgStore.add(d.P, { dir: "out", content: "its conversation deleted", status: "sending", srcHash: d.u.own, lxmfStamp: "", destHash: d.P });
    void d.u.self._propagateMessage(d.contact(), record);
    await until(() => d.u.self.stampShown(record.id), "the copy waits for the node's stamp");
    const copy = d.u.self._propagationCopies.get(record.id);

    d.u.self.stopStampsFor(d.P, "the conversation was deleted");
    await until(() => copy.state === "failed", "the copy stopped");
    assert.deepEqual([copy.error?.code, copy.error?.message], ["cancelled", "the conversation was deleted"]);
    assert.equal(d.me.client.nodeStamps.pending, 0, "the node stamp's work stopped");
    assert.equal(d.u.self.stampShown(record.id), null);
    await d.medium.settle();
    assert.equal(d.node.uploads.length, 0, "nothing was uploaded");
});

test("stampShown: the stamp's cost, the average once measured, when its work started (none while it waits its turn), and null for a message that waits for none", async () => {
    // Two DMs to a peer asking a stamp of work: the first's stamp is made, the second's waits its turn (lib/lxmf
    // makes message stamps one at a time).
    const d = await dmDevice({ peerCost: DEAR });
    const first = d.u.MsgStore.add(d.P, { dir: "out", content: "first", status: "queued", destHash: d.P });
    const second = d.u.MsgStore.add(d.P, { dir: "out", content: "second", status: "queued", destHash: d.P });
    const never = d.u.MsgStore.add(d.P, { dir: "out", content: "never sent", status: "queued", destHash: d.P });
    // A dispatch ends with its send: one whose stamp is cancelled throws, as the app's callers expect (they catch).
    const firstGoes = d.u.self._dispatchMessage(d.contact(), first);
    firstGoes.catch(() => {});
    await until(() => d.u.self.stampShown(first.id), "the first DM waits for its stamp");
    const asFirstShown = d.u.self.stampShown(first.id);
    assert.equal(asFirstShown.cost, DEAR, "its cost");
    assert.equal(asFirstShown.estimate, null, "no average until this device's speed is measured");
    const secondGoes = d.u.self._dispatchMessage(d.contact(), second);
    secondGoes.catch(() => {});
    await until(() => d.u.self.stampShown(second.id), "the second DM waits for its stamp");
    await until(() => typeof d.u.self.stampShown(first.id)?.started === "number", "the first stamp's work started");
    assert.ok(Math.abs(d.u.self.stampShown(first.id).started - Date.now()) < 60_000, "when, in ms since the epoch");
    assert.equal(d.u.self.stampShown(second.id).started, null, "the second waits its turn: its work has not started");
    assert.equal(d.u.self.stampShown(never.id), null, "a message that waits for no stamp");

    // The average, once measured: what the max stamp setting's measure gives for the cost (§8.4).
    const average = await d.me.client.stamps.estimateSeconds(DEAR);
    await until(() => Number.isFinite(d.u.self.stampShown(first.id)?.estimate), "the average measured");
    assert.equal(d.u.self.stampShown(first.id).estimate, average);

    // Cancelling the first starts the second's work, and the first waits for nothing.
    assert.equal(d.u.self.cancelStamp(first.id), true);
    await until(() => typeof d.u.self.stampShown(second.id)?.started === "number", "the second stamp's work started");
    assert.equal(d.u.self.stampShown(first.id), null);
    await within(assert.rejects(firstGoes, { code: "cancelled", message: STAMP_CANCELLED }), "the first send stopped");
    await until(() => recordOf(d, first.id)?.status === "failed", "the first DM failed");
    assert.equal(recordOf(d, first.id).sendError, STAMP_CANCELLED);
    assert.equal(d.u.self.cancelStamp(second.id), true);
    await within(assert.rejects(secondGoes, { code: "cancelled", message: STAMP_CANCELLED }), "the second send stopped");
    await until(() => d.me.client.stamps.pending === 0, "every stamp's work stopped");
    assert.equal(d.u.self.stampShown(second.id), null);
    assert.equal(d.u.self.cancelStamp(never.id), false, "nothing to cancel for a message that waits for none");
});

test("a contact added with its key and never heard: its DM gets the stamp that the announce bringing its route asks for, and its propagated copy carries the same one", async () => {
    const d = await dmDevice({ nodeCost: 1, heard: false });
    const record = d.u.MsgStore.add(d.P, { dir: "out", content: "the first message", status: "queued", destHash: d.P });
    await d.u.self._dispatchMessage(d.contact(), record);
    assert.deepEqual([recordOf(d, record.id).status, recordOf(d, record.id).lxmfStamp], ["sending", ""], "what it asks is not known yet");
    d.medium.drop = (from, raw) => from.name === "peer" && (raw[0] & 0x03) === 3; // its proofs are lost: the copy is wanted too
    const got = [];
    d.peer.client.on("message", ({ message }) => got.push(message));
    await asks(d.peer.client, 8);
    await until(() => got.length > 0, "the direct message taken");
    const stamp = toHex(got[0].stamp);
    assert.equal(recordOf(d, record.id).lxmfStamp, stamp);
    await d.u.self._propagateMessage(d.contact(), recordOf(d, record.id));
    await until(() => recordOf(d, record.id).status === "propagated", "the copy taken by the node");
    const copy = d.u.self._propagationCopies.get(record.id)?.message ?? got[0];
    assert.equal(toHex(copy.stamp), stamp, "the same stamp");
});

test("a contact never heard that asks a stamp above the max stamp setting: its DM fails, saying so, and no copy goes", async () => {
    const d = await dmDevice({ nodeCost: 1, heard: false });
    d.me.client.maxStampCost = 20; // as app.js gives it from the setting
    const record = d.u.MsgStore.add(d.P, { dir: "out", content: "too dear", status: "queued", destHash: d.P });
    await d.u.self._dispatchMessage(d.contact(), record);
    await asks(d.peer.client, DEAR);
    await until(() => recordOf(d, record.id).status === "failed", "the message failed");
    assert.match(recordOf(d, record.id).sendError, /ask for a stamp of cost 40, above your max stamp of/);
    await d.medium.settle();
    assert.equal(d.node.uploads.length, 0, "nothing was uploaded");
});
