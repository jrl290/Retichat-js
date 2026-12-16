/**
 * REGRESSION GUARD — RFed SPEC §17.11 sent-message sync.
 *
 * A device that sends as its distro D also sends D a copy of the message,
 * marked 0xFB = "rfed.distro.sent", 0xFC = recipient, 0xFD = the sending
 * device's own lxmf.delivery address. RFed hands it to every device of D;
 * each one stores it as an OUTGOING message in the conversation with the
 * recipient, except the sender, which recognises its own echo by 0xFD.
 * Without this, a message sent from the phone never appears on the laptop,
 * and the conversation there shows only the other side.
 *
 * Since RFed version 3 the copy goes as Distro Sync, `/distro/sync` on
 * rfed.link (RFed-spec-next RFed.md §5.5): the mark, the copy sealed for D,
 * and LXMF's stamp over both, proved by the node's `[true]`, and sent when
 * rfed.link comes up (an accepted hello on a new link, or a STALE link that
 * recovers). Until then it was an LXMF upload to the propagation node on the
 * propagation link, proved by a packet proof, and the propagation link's
 * coming-up sent it. James's rulings on what a device owes its distro
 * (DESIGN_PRINCIPLES §3) hold for the link that carries it now.
 *
 * These tests run the real shipped method bodies from app.js against stubs,
 * with real identities (lib/reticulum), real LXMF packing (lib/lxmf) and real
 * encryption. Where rfed.link's own events are under test (its coming-up,
 * its recovery, its close), it is a real lib/reticulum link to an RFed
 * node's end, two endpoints joined in process (test_link_pair.mjs).
 *
 * Run: node --test distro_sent_sync.test.mjs
 */
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Identity, Link, LinkState, LINK_MDU, VirtualClock } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { Emitter } from "./lib/reticulum/emitter.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf, sha256 } from "./lib/hashes.js";
import { Field, PayloadRefused, Validity, isDeliveryNotification, notificationTicketOf, packMessage, readMessage, validityOf } from "./lib/lxmf/index.js";
import {
    DISTRO_SENT_TYPE, FIELD_CUSTOM_DATA, FIELD_CUSTOM_META, FIELD_CUSTOM_TYPE,
    distroControlType, distroSentCopyFromFields, reactionField, sentHashFromFields,
} from "./lib/message_fields.js";
import { setSentHash } from "./lib/retichat_field.js";
import { receivedRecord } from "./lib/retichat_message.js";
import { readChannelSync } from "./lib/channel_sync.js";
import { groupEntriesOfPayload, readGroupSync } from "./lib/group_sync.js";
import { isRefusal, refuseAsPython } from "./lib/msgpack_keys.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { DistroUploads } from "./lib/distro_upload.js";
import { DistroOutbox, UnprovedUploads, channelSyncEntryId, sentCopyEntryId } from "./lib/distro_outbox.js";
import { sealForSync } from "./lib/distro_sync.js";
import * as Rfed from "./lib/rfed.js";
import { SendTransfers } from "./lib/send_progress.js";
import { appImports, build, compile, constValue, fn, install, installMethods, memoryStorage, withoutBackup, until as untilSaid, events as signals, failOnSilentThrows } from "./test_app_source.mjs";
import { T0, rfedPair, until } from "./test_link_pair.mjs";
import { groupClient, settle as settleClients } from "./test_group_net.mjs";

failOnSilentThrows();

const app = await readFile(new URL("./app.js", import.meta.url), "utf8");
/** Every name app.js imports, as its modules export them (test_app_source.mjs appImports). */
const APP_IMPORTS = await appImports();

function extractMethod(source, signature) {
    const start = source.indexOf(`\n    ${signature} {`);
    assert.notEqual(start, -1, `${signature} is missing from app.js`);
    const bodyStart = source.indexOf("{", start + signature.length);
    let depth = 0;
    for (let i = bodyStart; i < source.length; i++) {
        if (source[i] === "{") depth++;
        else if (source[i] === "}") {
            depth--;
            if (depth === 0) return source.slice(bodyStart + 1, i);
        }
    }
    throw new Error(`could not brace-match ${signature}`);
}

const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");

const R = "0123456789abcdef0123456789abcdef";          // the recipient
const OTHER_DEVICE = "fedcba9876543210fedcba9876543210"; // another device of D

// ── helper ──────────────────────────────────────────────────────────────────

test("constants match upstream LXMF and LXMF-rust distro.rs", () => {
    assert.equal(FIELD_CUSTOM_TYPE, 0xFB);
    assert.equal(FIELD_CUSTOM_DATA, 0xFC);
    assert.equal(FIELD_CUSTOM_META, 0xFD);
    assert.equal(DISTRO_SENT_TYPE, "rfed.distro.sent");
    assert.deepEqual([Field.CUSTOM_TYPE, Field.CUSTOM_DATA, Field.CUSTOM_META], [FIELD_CUSTOM_TYPE, FIELD_CUSTOM_DATA, FIELD_CUSTOM_META],
        "lib/message_fields.js's field numbers are lib/lxmf's own");
});

test("distroSentCopyFromFields reads a valid marker, str or bin", () => {
    const str = new Map([[0xFB, "rfed.distro.sent"], [0xFC, R], [0xFD, OTHER_DEVICE]]);
    assert.deepEqual(distroSentCopyFromFields(str), { toHex: R, byHex: OTHER_DEVICE });
    const enc = (s) => new TextEncoder().encode(s);
    const bin = new Map([[0xFB, enc("rfed.distro.sent")], [0xFC, enc(R.toUpperCase())], [0xFD, enc(OTHER_DEVICE.toUpperCase())]]);
    assert.deepEqual(distroSentCopyFromFields(bin), { toHex: R, byHex: OTHER_DEVICE }, "bin values, lowercased");
});

test("a bad 0xFC keeps the marker but has no recipient (drop, not today's path)", () => {
    for (const bad of ["abc", R + "00", "zz" + R.slice(2), "", null]) {
        const fields = new Map([[0xFB, "rfed.distro.sent"], [0xFD, OTHER_DEVICE]]);
        if (bad !== null) fields.set(0xFC, bad);
        assert.deepEqual(distroSentCopyFromFields(fields), { toHex: null, byHex: OTHER_DEVICE }, `0xFC=${bad}`);
    }
    assert.deepEqual(distroSentCopyFromFields(new Map([[0xFB, "rfed.distro.sent"], [0xFC, R]])),
        { toHex: R, byHex: "" }, "missing 0xFD is an empty sender, as in distro.rs");
});

test("other custom types and non-maps carry no marker", () => {
    assert.equal(distroSentCopyFromFields(new Map([[0xFB, "rfed.distro.transfer"], [0xFC, R], [0xFD, OTHER_DEVICE]])), null);
    assert.equal(distroSentCopyFromFields(new Map([[0xFC, R], [0xFD, OTHER_DEVICE]])), null);
    assert.equal(distroSentCopyFromFields(new Map()), null);
    assert.equal(distroSentCopyFromFields(null), null);
    assert.equal(distroSentCopyFromFields(undefined), null);
    assert.equal(distroSentCopyFromFields({ 0xFB: "rfed.distro.sent" }), null);
});

// ── send ────────────────────────────────────────────────────────────────────

test("a DM's dispatch sends the copy once, only when sending as the distro to someone else", () => {
    // _dispatchMessage holds the send path since sends made before
    // initialization are queued: sendMessage dispatches at once when it can,
    // _dispatchQueued dispatches each queued record once when it can't.
    const body = extractMethod(app, "async _dispatchMessage(contact, outMsg)");
    const calls = body.match(/_sendDistroSentCopy\(/g) || [];
    assert.equal(calls.length, 1, "exactly one call site in _dispatchMessage");
    // It names M by its LXMF hash (key 12, REACTIONS-DESIGN.md §5.2), once _sentHashFor knows it. A DM carried on
    // after the session stopped in its stamp (`resumed`, LXMF_BEHAVIOUR.md §11.1) goes as the same message, and is
    // owed its copy once in all: the record is marked (sentCopyOwed) only once _sendDistroSentCopy has owed the copy,
    // and a resumed dispatch skips it only when that mark is set, so a session stopped before the copy was owed (in
    // the stamp, or while the copy was packed) owes it after the restart. The next two tests run both cases.
    assert.match(body, /if \(sender\.isDistro && contact\.destHash !== sender\.hash && !\(resumed && outMsg\.sentCopyOwed\)\) \{\s*this\._sentHashFor\(contact, outMsg\)\s*\.then\(\(hash\) => this\._sendDistroSentCopy\(contact\.destHash, "", content, \{ hash \}\)\)\s*\.then\(\(\) => MsgStore\.update\(contact\.destHash, outMsg\.id, \{ sentCopyOwed: true \}\)\)\s*\.catch\(/);
    const code = withoutComments(app);
    assert.equal(count(code, /\bsentCopyOwed\b/g), 2, "the mark: read by the dispatch's skip, set once the copy is owed, and nowhere else");
    assert.equal(count(extractMethod(code, "async _dispatchMessage(contact, outMsg)"), /\bsentCopyOwed\b/g), 2);
    const copyAt = body.indexOf("_sendDistroSentCopy(");
    assert.ok(copyAt < body.indexOf("setTimeout("), "sent before, not inside, the propagation fallback timer");
    // After, not before, M's dispatch: a _sendPacket that throws ends
    // _dispatchMessage before the copy starts, so siblings never show a
    // message that never left.
    assert.ok(copyAt > body.indexOf("this._sendPacket("), "sent only after the direct dispatch returned");
    // One dispatch per user message, from either entry point.
    for (const sig of ["sendMessage(contact, content, attachments = [])", "_dispatchQueued()"]) {
        assert.equal((extractMethod(app, sig).match(/this\._dispatchMessage\(/g) || []).length, 1, `${sig} dispatches once`);
    }
    // No other path that can re-send the same message may copy it again.
    // (The direct send over a peer's link is lib/lxmf's now, not the page's.)
    // (The Distro identity transfer is built in the session now, RnsClient.sendDistroIdentity, from the page's
    // App._sendDistroViaLxmf.)
    for (const sig of ["sendMessage(contact, content, attachments = [])", "_dispatchQueued()", "async _propagateMessage(contact, outMsg)",
        "async _flushPropagation()", "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "async _sentHashFor(contact, outMsg)", "async _sendDistroViaLxmf()", "async sendDistroIdentity(destHash)"]) {
        assert.doesNotMatch(extractMethod(app, sig), /_sendDistroSentCopy|DISTRO_SENT_TYPE/, `${sig} must not copy`);
    }
    // The other call is a DM reaction's (sendReaction, REACTIONS-DESIGN.md
    // §2), which has no record and no re-send path of its own.
    assert.equal((app.match(/_sendDistroSentCopy\(/g) || []).length, 3, "one definition, a DM's call and a DM reaction's");
    assert.equal((extractMethod(app, "async sendReaction(contact, record, emoji)").match(/_sendDistroSentCopy\(/g) || []).length, 1, "a DM reaction copies once");
});

/** test_group_net.mjs's client `u` (lib/lxmf's client behind it: what it is handed is `u.sent`, what is owed the
 *  Distro `u.owed`), with a DM's send path compiled onto it from app.js: _dispatchMessage and what it calls, and
 *  the queue's carry-on (_dispatchQueued). The page's timers (the propagated copy's delay, the send ceiling) never
 *  fire here. */
function dmSends(u) {
    const env = {
        ...APP_IMPORTS, MsgStore: u.MsgStore, GroupMsgStore: u.GroupMsgStore, GroupStore: u.GroupStore, ContactStore: u.ContactStore,
        Harness: u.Harness, console: quiet, Date, IdMgr: { has: true, id: u.me, pubKey: u.pubKey }, DistroManager: u.DistroManager,
        NameLedgerStore: u.NameLedgerStore, OwnNames: { message: u.name }, setTimeout: () => 0, clearTimeout() {},
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
        Attachments: { warm: async () => [], cool() {} },
        // No channel here: no post of one to carry on (_dispatchQueued, LXMF_BEHAVIOUR.md §11.1).
        ChannelStore: { getAll: () => [] }, ChannelMsgStore: { get: () => [] },
    };
    Object.assign(u.self, {
        _pendingTimeouts: new Map(), _propagationCopies: new Map(), _sendTransfers: new SendTransfers(), _onSendProgress: [],
        _cfg: { propagationNodeHash: "b".repeat(32) }, _attachmentFieldNow: () => null, _attachmentField: async () => null,
    });
    installMethods(u.self, env, [
        "async _dispatchMessage(contact, outMsg)", "_dispatchQueued()",
        "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "_followStamp(outgoing, contactHash, messageId)", "_followTransfer(outgoing, convHash, msgId, leg)",
        "async _propagateMessage(contact, outMsg)", "async _sentHashFor(contact, outMsg)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_recordNameDelivered(contactHash, msgId)", "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
        "async _sendDistroSentCopy(recipientHex, title, content, sent = null)",
    ]);
    return u;
}

/** Waits until `check()` holds, the clients settled between each look; a failure naming `what` after `ms` real
 *  milliseconds (a failure bound only, never a pass path: the condition is the event waited for). */
async function settledUntil(check, what, ms = 30_000) {
    for (const started = Date.now(); Date.now() - started < ms;) {
        await settleClients();
        if (check()) return;
        await new Promise((resolve) => setImmediate(resolve));
    }
    assert.fail(`not within ${ms / 1000} s: ${what}`);
}

/** The Distro sent copy a DM's dispatch owes on its own, fire-and-forget (_sentHashFor, then _sendDistroSentCopy,
 *  which packs, seals and owes it), followed on client `u`: the result says whether any of that work is in
 *  flight, so a test waits for it to end before it counts what was owed. */
function followCopies(u) {
    const inFlight = new Set();
    for (const name of ["_sentHashFor", "_sendDistroSentCopy"]) {
        const method = u.self[name];
        u.self[name] = (...args) => {
            const work = method(...args);
            inFlight.add(work);
            const done = () => inFlight.delete(work);
            work.then(done, done);
            return work;
        };
    }
    return () => inFlight.size > 0;
}

test("a DM carried on after the session stopped in its stamp (LXMF_BEHAVIOUR.md §11.1) goes as the same message, and the Distro is owed one sent copy of it in all", async () => {
    // The device sends as its Distro, to a contact who asks a stamp of work. lib/lxmf makes the stamp before the
    // message goes, and the direct send waits for it (§8.4), so the sent copy (RFed SPEC §17.11), which follows the
    // direct send, is not owed yet. The session stops while the stamp is made (its last tab closed): the message
    // never went. The next session carries it on (_dispatchQueued): the same message, its first packing's signer,
    // time and ticket, so the same hash; and the Distro is owed one sent copy of it, naming that hash.
    const storage = memoryStorage();
    const [me, distro, peer] = await Promise.all([Identity.create(), Identity.create(), Identity.create()]);
    const P = lxmfHash(peer);
    const first = dmSends(await groupClient({ me, storage, distro, name: "You" }));
    first.know(peer);
    await settleClients();
    const handOn = first.self._lxmf.send;
    first.self._lxmf.costAskedBy = () => 8;
    first.self._lxmf.send = (message, options) => {
        const outgoing = handOn(message, options);
        // The stamp is being made, and the session stops before it is: never ready.
        outgoing.state = "stamping";
        outgoing._ready = () => {};
        return outgoing;
    };
    const record = first.MsgStore.add(P, { dir: "out", content: "caught in its stamp", status: "queued", destHash: P });
    void first.self._dispatchMessage(first.ContactStore.get(P), record);
    const held = () => first.MsgStore.get(P).find((m) => m.id === record.id);
    await settledUntil(() => held()?.stamping === true, "its stamp being made");
    const cut = held();
    assert.deepEqual([cut.status, cut.waitFor, cut.srcHash], ["queued", "stamp", lxmfHash(distro)], "(fixture) not gone, its stamp being made, as the Distro");
    assert.equal(first.owed.length, 0, "(fixture) the sent copy follows the direct send, which waits for the stamp: none owed yet");
    const firstPacking = first.sent.at(-1).message;
    assert.equal(firstPacking.hashHex, cut.lxmfHash);

    // The next session, over the same storage: the carry-on at its first registration.
    const next = dmSends(await first.reload());
    const copying = followCopies(next);
    next.know(peer);
    await settleClients();
    next.self._dispatchQueued();
    const carried = () => next.MsgStore.get(P).find((m) => m.id === record.id);
    await settledUntil(() => next.sent.length === 1 && carried()?.status === "sending", "the carried-on send");
    const again = next.sent[0].message;
    assert.deepEqual([again.hashHex, Number(again.timestamp), toHex(again.sourceHash)], [cut.lxmfHash, cut.lxmfTimestamp, lxmfHash(distro)],
        "the same message: its first packing's time, ticket and signer, so its hash");
    assert.equal(carried().lxmfTicket, cut.lxmfTicket);
    // Its copy, owed once its stamp is made, and the record marked once it is; no copy work left in flight.
    await settledUntil(() => carried()?.sentCopyOwed === true && !copying(), "the carried-on message's sent copy owed, and its record marked");
    const copies = [...first.owed, ...next.owed].filter((entry) => entry.kind === "sent");
    assert.equal(copies.length, 1, "one sent copy of it owed the Distro, in all");
    const fields = (await readMessage(Uint8Array.from(Buffer.from(copies[0].packed, "base64")))).fields;
    assert.equal(sentHashFromFields(fields), cut.lxmfHash, "naming the message that went");
});

test("a DM carried on after the session stopped in its stamp, its sent copy owed before the stamp began, is not owed it again: one in all, naming the same message", async () => {
    // A DM to a Distro address goes propagated only (no direct send), so its sent copy is owed at once, and the
    // propagated copy, with no stamp decided by a direct send, waits for the stamp its recipient asks (§8.4). The
    // session stops while that stamp is made; the next carries the message on as the same message, its copy
    // already owed.
    const [me, distro, theirs] = await Promise.all([Identity.create(), Identity.create(), Identity.create()]);
    const T = lxmfHash(theirs);
    const first = dmSends(await groupClient({ me, storage: memoryStorage(), distro, name: "You" }));
    first.know(theirs);
    Object.assign(first.ContactStore.get(T), { isDistro: true });
    first.ContactStore._save();
    await settleClients();
    const record = first.MsgStore.add(T, { dir: "out", content: "to a Distro address", status: "queued", destHash: T });
    const held = () => first.MsgStore.get(T).find((m) => m.id === record.id);
    const copyingFirst = followCopies(first);
    await first.self._dispatchMessage(first.ContactStore.get(T), record);
    // The dispatch owes the copy on its own (packed and sealed, then owed) and marks the record once it is: waited
    // for, before the session stops.
    await settledUntil(() => held()?.sentCopyOwed === true && !copyingFirst(), "(fixture) its sent copy owed, and its record marked");
    assert.equal(first.owed.filter((entry) => entry.kind === "sent").length, 1, "(fixture) its sent copy owed before the propagated copy's stamp");
    const handOn = first.self._lxmf.send;
    first.self._lxmf.costAskedBy = () => 8;
    first.self._lxmf.send = (message, options) => {
        const outgoing = handOn(message, options);
        outgoing.state = "stamping";
        outgoing._ready = () => {};
        return outgoing;
    };
    void first.self._propagateMessage(first.ContactStore.get(T), held());
    await settledUntil(() => held()?.stamping === true, "the propagated copy's stamp being made");
    const cut = held();

    const next = dmSends(await first.reload());
    const copying = followCopies(next);
    next.know(theirs);
    await settleClients();
    next.self._dispatchQueued();
    await settledUntil(() => next.MsgStore.get(T).find((m) => m.id === record.id)?.resumed === undefined, "the carried-on dispatch");
    void next.self._propagateMessage(next.ContactStore.get(T), next.MsgStore.get(T).find((m) => m.id === record.id));
    await settledUntil(() => next.sent.length === 1, "the carried-on propagated copy");
    assert.equal(next.sent[0].message.hashHex, cut.lxmfHash, "the same message");
    // Any copy work the carried-on dispatch started has ended before what was owed is counted.
    await settledUntil(() => !copying(), "no sent copy still being owed");
    const copies = [...first.owed, ...next.owed].filter((entry) => entry.kind === "sent");
    assert.equal(copies.length, 1, "its sent copy not owed again: one in all");
    assert.equal(sentHashFromFields((await readMessage(Uint8Array.from(Buffer.from(copies[0].packed, "base64")))).fields), cut.lxmfHash);
});


/** LXMF's terms at the RFed node, as its lxmf.propagation announce gives
 *  them: a Distro Sync is stamped at 16 less 8 (RFed.md §5.5). */
const TERMS = { cost: 16, flexibility: 8, limit: null };

/** The shipped send path of what the distro is owed (RFed version 3: Distro
 *  Sync on rfed.link), from the user's action to the node's answer. */
const OUTBOX_METHODS = [
    "async _sendDistroSentCopy(recipientHex, title, content, sent = null)", "async _oweDistroMessage({ fields, title = \"\", content = \"\", label, entry })",
    "async _sealForDistroSync(packed, label)", "_oweDistro(entry)", "_rfedCarrier()", "async _sendDistroOutbox(link, trigger)",
    "_distroAttemptOpen(entry, link)", "_unprovedSince(entry, comingUp)", "async _uploadOwed(link, entry, comingUp = null)", "_stillOwed(entry)",
    "_dropMembershipOwedToOtherDistros()", "_distroOwedOutcome(entry, how, error)", "_distroOwedNeverLeft(entry, error)",
    "async _buildDistroSync(entry, distroKey)", "_distroSealed(entry, distroKey)", "_askRfedPropagationAnnounce(why)",
    "_uploadForDistro(link, syncData, entry)", "_requestKeptWhenLost(link, path, data, options, heardLost)", "_onDistroSyncRefused(entry, read)",
    "_rfedRefusalClosesLink(read, what)", "_closeRefusedRfedLink(key, what)",
];

/**
 * A stand-in rfed.link as _uploadForDistro uses it (lib/reticulum's Link): a
 * request goes with request(path, data, options), which gives it at once in a
 * PendingRequest's shape (`sentAs`, `packetHash`, `response`, its "delivered"
 * event); one
 * that fits a packet (its data and about 28 bytes within the link MDU) is
 * handed on as a packet, "delivered" in a later microtask (the node holds it
 * at the send). Its answer, `response`, is given by the node at once
 * (`answers` "auto": `[true]`, after it was delivered) or when the test says
 * (answer()). Every request lands in `sent`, with its data as it goes on the
 * link (`raw`, the packed value).
 */
function rfedLink(sent, { answers = "auto" } = {}) {
    const link = {
        state: LinkState.ACTIVE,
        closes: 0,
        close() { link.state = LinkState.CLOSED; link.closes++; },
        request(path, data = null, options = {}) {
            const request = Object.assign(new Emitter(), { link, path, data, options, raw: Buffer.from(msgpack.encode(data)), sentAs: null, answered: false });
            request.response = new Promise((resolve, reject) => {
                request.answer = (value) => { request.answered = true; resolve({ data: value, raw: Buffer.from(msgpack.encode(value)), request }); };
                request.fail = (error) => { request.answered = true; reject(error); };
            });
            request.response.catch(() => {});
            sent.push(request);
            assert.equal(link.state, LinkState.ACTIVE, "nothing is sent on a link that is not up");
            assert.ok(request.raw.length + 28 <= LINK_MDU, "a Distro Sync here fits one packet");
            request.sentAs = "packet";
            request.packetHash = sha256(Buffer.concat([request.raw, Buffer.from(String(sent.length))]));
            queueMicrotask(() => request.emit("delivered", request));
            if (answers === "auto") queueMicrotask(() => request.answer([true]));
            return request;
        },
    };
    return link;
}

/** A /distro/sync request as the RFed node reads it (RFed.md §5.5): one bin, the mark, the message for the distro, and the stamp over both. */
function readSync(request) {
    assert.ok(request, "a Distro Sync was sent");
    assert.equal(request.path, "/distro/sync");
    const value = Rfed.decode(request.raw);
    assert.ok(value instanceof Uint8Array, "one bin");
    const bytes = Buffer.from(value);
    assert.equal(bytes.subarray(0, 16).toString("ascii"), "rfed.distro.sync", "the mark");
    return { sealed: bytes.subarray(16, -32), stamp: bytes.subarray(-32) };
}

/** The LXMF message a Distro Sync carries for `distro`, opened with its key: destination, then what was encrypted to it. */
async function copyOf(request, distro) {
    const { sealed } = readSync(request);
    const opened = await distro.decrypt(Uint8Array.from(sealed.subarray(16)));
    assert.ok(opened, "the distro's key opens it");
    return Buffer.concat([sealed.subarray(0, 16), opened.plaintext]);
}

/**
 * The shipped send path of the copy: _sendDistroSentCopy owes it to the
 * distro (lib/distro_outbox.js), and it goes as Distro Sync on rfed.link
 * when that link is up (`linkUp`) or when it comes up (`up()`, the
 * _sendDistroOutbox that the run after an accepted hello on a new link
 * makes, _runAfterHello).
 */
async function makeSend({ distro, deviceHash, answers = "auto", linkUp = true }) {
    const sent = [];
    const events = [];
    const storage = memoryStorage();
    const link = rfedLink(sent, { answers });
    const self = {
        ...withoutBackup(),
        ownHash: deviceHash,
        _cfg: { rfedNodeHash: "ab".repeat(16) },
        _rfedLinks: new Map(linkUp ? [["link", link]] : []),
        _rfedReopenArmed: new Set(),
        _rfedLxmfTerms: TERMS,
        _distroOutboxInFlight: new Map(),
        _propComingUps: 0,
        _distroUnproved: new UnprovedUploads(),
        // rfed.link is held while a node is configured and re-opened on its
        // own events: nothing here may start it, nor open any other link.
        _ensureRfedLink: () => { throw new Error("the copy must not start rfed.link"); },
        _redriveRfedLink: () => { throw new Error("the copy must not start rfed.link"); },
        _endpoint: { openLink: () => { throw new Error("the copy must not open a link"); } },
        // A stand-in stamp: distro_sync.test.mjs has the real one.
        _computePropagationStamp: async () => Buffer.alloc(32, 0x5a),
        _requestPath() {},
        _registerDistro: () => Promise.resolve(true),
        _heardOn() {},
        _lossWatch: new Map(),
        _distroUploads: new DistroUploads({ log: { error() {}, warn() {} } }),
    };
    const DistroManager = distro
        ? { has: true, identity: distro, lxmfDeliveryHash: lxmfHash(distro), pubKey: toHex(distro.publicKey) }
        : { has: false, identity: null, lxmfDeliveryHash: null, pubKey: null };
    // What the page says of a copy's outcome, and its outbox's writes: what a test waits on (`until`).
    const said = signals();
    const Harness = {
        event: (kind, detail) => { events.push({ kind, detail }); said.notify(); },
        error: (where, e) => { events.push({ kind: "error", detail: { where, message: e.message } }); said.notify(); },
    };
    const quiet = { log() {}, warn() {}, error() {} };
    const env = {
        DistroManager, Buffer, Identity, Harness, console: quiet, Rfed, LinkState, msgpack,
        Field, DISTRO_SENT_TYPE, setSentHash, reactionField, packMessage, fromHex, toHex, sha256,
        DistroOutboxStore: new DistroOutbox({ get: storage.sGet, set: storage.sSet }), sentCopyEntryId, channelSyncEntryId,
        sealForSync, sGet: storage.sGet,
    };
    install(self, env, OUTBOX_METHODS);
    // The upload that owing the copy starts while rfed.link is up (_oweDistro)
    // is not awaited there: each one is kept, so that run() waits for it.
    const uploads = [];
    const uploadOwed = self._uploadOwed;
    self._uploadOwed = (...args) => { const upload = uploadOwed(...args); uploads.push(upload); return upload; };
    return {
        /** The copy owed, and handed to rfed.link when it is up (its upload's promise), by the time this settles. */
        run: async (to, content) => { await self._sendDistroSentCopy(to, "", content); await Promise.allSettled(uploads); },
        /** rfed.link comes up: the node accepts the hello on a new link, and the run after it sends what is owed. */
        up: async (on = link) => { self._rfedLinks.set("link", on); await self._sendDistroOutbox(on, "hello"); },
        /** Until `check()` holds, looked at each thing the page says (Harness) and each write of its storage. */
        until: (check, what) => untilSaid([storage.watch, said.watch], check, what),
        owed: () => env.DistroOutboxStore.list(),
        sent, self, events, link,
        /** The node answers the request `request` (the last one unless given) with `value`, `[true]` unless given. */
        answer: (value = [true], request = sent.at(-1)) => {
            if (!request || request.answered) return false;
            request.answer(value);
            return true;
        },
    };
}

test("the copy is D→D, signed by D, with 0xFB/0xFC/0xFD, sent to D as Distro Sync", async () => {
    const distro = await Identity.create();
    const D = lxmfHash(distro);
    const { run, sent } = await makeSend({ distro, deviceHash: OTHER_DEVICE });
    await run(R, "hello from the phone");
    assert.equal(sent.length, 1, "one Distro Sync");
    assert.equal(sent[0].path, "/distro/sync", "on rfed.link, as /distro/sync (RFed.md §5.5)");
    const { sealed } = readSync(sent[0]);
    assert.equal(sealed.subarray(0, 16).toString("hex"), D, "for D, as LXMF would upload it: D, then the message encrypted to D");
    const packed = await copyOf(sent[0], distro);
    assert.equal(packed.subarray(0, 16).toString("hex"), D, "destination D");
    assert.equal(packed.subarray(16, 32).toString("hex"), D, "source D");
    const payload = packed.subarray(96);
    const hashed = Buffer.concat([packed.subarray(0, 32), payload]);
    assert.ok(await distro.verify(Buffer.concat([hashed, sha256(hashed)]), packed.subarray(32, 96)), "signed with D's key");
    const [, title, content, fields] = msgpack.decode(payload);
    assert.equal(Buffer.from(title).toString(), "");
    assert.equal(Buffer.from(content).toString(), "hello from the phone");
    assert.equal(fields.get(0xFB), "rfed.distro.sent");
    assert.equal(fields.get(0xFC), R);
    assert.equal(fields.get(0xFD), OTHER_DEVICE);
    assert.equal(fields.has(0x0C), false, "no ticket: no delivery notification for the copy");
});

test("the copy is said sent when the node's [true] answers its Distro Sync, never when its request leaves", async () => {
    // Review of 69ff01e (2026-10-03), CHECK_THESE_THINGS_FIRST §14: until
    // then the log said "propagated" and "distro-sent-copy" fired as soon as
    // link.send queued the packet, with nothing watching for the proof. Since
    // RFed version 3 the node's [true] to the request is that proof (RFed.md
    // §5.5), and a refusal is none.
    const distro = await Identity.create();
    const send = await makeSend({ distro, deviceHash: OTHER_DEVICE, answers: "manual" });
    await send.run(R, "hello");
    assert.equal(send.sent.length, 1, "sent");
    assert.deepEqual(send.events, [], "not said sent while unanswered");
    assert.equal(send.owed().length, 1, "owed until the node's [true]");
    assert.equal(send.answer([false, "failed"]), true);
    await send.until(() => send.events.length === 1, "the refusal said");
    assert.deepEqual(send.events.map((e) => [e.kind, e.detail.where ?? null, e.detail.message ?? null]),
        [["error", "distro-sent-copy", "the node did not take it (refused: failed)"]], "a refusal is no proof: a loss, said");
    assert.equal(send.owed().length, 1, "still owed");
    send.events.length = 0;
    // The next coming-up sends it again, and the node's [true] proves it.
    await send.up();
    assert.equal(send.sent.length, 2);
    assert.deepEqual(send.events, []);
    assert.equal(send.answer([true]), true);
    await send.until(() => send.events.length === 1 && send.owed().length === 0, "proved by the [true]: said, and owed no more");
    assert.deepEqual(send.events, [{ kind: "distro-sent-copy", detail: { to: R.slice(0, 12), how: "packet" } }]);
    assert.deepEqual(send.owed(), []);
});

test("with no rfed.link up the copy is owed, never lost and never a reason to start a link; it goes when rfed.link comes up", async () => {
    // Review of 9f058e9 (2026-10-03): the copy waited in memory on
    // _whenPropagationLinkUp, which rejected at once while the propagation
    // node's key was unknown and was rejected by disconnect(), so it was
    // lost and the sibling never showed the message.
    const distro = await Identity.create();
    const send = await makeSend({ distro, deviceHash: OTHER_DEVICE, linkUp: false });
    await send.run(R, "while the link is down");
    assert.deepEqual([send.sent.length, send.owed().length, send.events], [0, 1, []]);
    // A link that is there but not ACTIVE (STALE, say) carries nothing either: its recovery is the event.
    send.link.state = LinkState.STALE;
    send.self._rfedLinks.set("link", send.link);
    await send.run(R, "while the link is STALE");
    assert.deepEqual([send.sent.length, send.owed().length], [0, 2]);
    send.link.state = LinkState.ACTIVE;
    await send.up();
    assert.equal(send.sent.length, 2);
    const contents = [];
    for (const request of send.sent) contents.push(Buffer.from(msgpack.decode((await copyOf(request, distro)).subarray(96))[2]).toString());
    assert.deepEqual(contents, ["while the link is down", "while the link is STALE"], "oldest first");
    await send.until(() => send.owed().length === 0 && send.events.length === 2, "both proved by the node's answers, and said");
    assert.deepEqual(send.owed(), []);
    assert.deepEqual(send.events.map((e) => e.kind), ["distro-sent-copy", "distro-sent-copy"]);
});

test("the copy waits for rfed.link and never starts a link: rfed.link's own comings-up send it", () => {
    // When a link comes up is its own events' call: rfed.link is held while
    // a node is configured (_rfedPersistentBound) and re-opened on its own
    // events. (Starting the propagation link for the copy once meant a flush
    // that re-propagated M inside its direct window.) A link is opened by the
    // endpoint (openLink) or by lib/lxmf's client (linkTo): neither is named.
    for (const sig of ["async _sendDistroSentCopy(recipientHex, title, content, sent = null)", "async _oweDistroMessage({ fields, title = \"\", content = \"\", label, entry })",
        "_oweDistro(entry)", "async _sendDistroOutbox(link, trigger)",
        "async _uploadOwed(link, entry, comingUp = null)", "async _buildDistroSync(entry, distroKey)", "_uploadForDistro(link, syncData, entry)",
        "async _sendDistroNeverLeft(trigger)"]) {
        assert.doesNotMatch(extractMethod(app, sig),
            /_ensureRfedLink|_redriveRfedLink|_rfedLinkFor|_rfedRequest|_rfedAsk|_ensurePropagationLink|_establishPropagationLink|_redrivePropagationLink|\bopenLink\b|\blinkTo\b/, sig);
    }
    assert.match(extractMethod(app, "async _sendDistroSentCopy(recipientHex, title, content, sent = null)"), /this\._oweDistroMessage\(\{/);
    assert.match(extractMethod(app, "async _oweDistroMessage({ fields, title = \"\", content = \"\", label, entry })"), /this\._oweDistro\(\{/);
    assert.doesNotMatch(app, /_whenPropagationLinkUp|_propLinkUpWaiters/, "nothing waits in memory for a link any more");
    // An accepted hello on a new link: its run, after the Distro's own step and its queue.
    assert.match(extractMethod(app, "async _runAfterHello(link, hello, comingUp)"),
        /if \(first\.pullDistros && !gone\(\)\) \{[\s\S]*?\}\s*if \(comingUp && !gone\(\)\) await this\._sendDistroOutbox\(link, "hello"\);/);
    // "recovered" (STALE -> ACTIVE: the link's "active"), on the link that carries the outbox only: makeRfedLink below.
    assert.match(extractMethod(app, "_ensureRfedLink()"), /link\.on\("active", \(\) => \{\s*if \(this\._rfedCarrier\(\) !== link\) return;[\s\S]*?this\._sendDistroOutbox\(link, "recovered"\);\s*\}\);/);
    // The propagation link is lib/lxmf's now, and carries none of it: the page has none of its own.
    assert.doesNotMatch(withoutComments(app), /_onPropagationLinkEstablished|_establishPropagationLink/);
});

/**
 * `source` with its comments taken out and nothing else: strings, template
 * literals and regular expression literals are kept as they are, so what is
 * left is what the code says, not what its comments say about it. A "/"
 * begins a regular expression where an expression may begin (after an
 * operator, a bracket or a keyword), as a JavaScript parser decides it.
 * With `blank`, what those literals hold is spaces instead (their newlines
 * kept, a template's ${…} code kept), so code without comments keeps its
 * length and only its shape is left: its names and its brackets, and no
 * bracket of a string among them (members, below).
 */
function withoutComments(source, blank = false) {
    const n = source.length;
    let i = 0, out = "", last = "", word = "";
    const regexMayFollow = () => /[\w$]/.test(last)
        ? /^(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/.test(word)
        : last === "" || "(,=:[!&|?{};+-*%<>~^}".includes(last);
    const text = (said) => blank ? said.replace(/[^\n]/g, " ") : said;
    const literal = (start) => { out += text(source.slice(start, i)); last = "\""; word = ""; };
    const string = (quote) => {
        const start = i++;
        while (i < n && source[i] !== quote) i += source[i] === "\\" ? 2 : 1;
        i++;
        literal(start);
    };
    const regex = () => {
        const start = i++;
        let inClass = false;
        for (; source[i] !== "/" || inClass; i++) {
            if (i >= n || source[i] === "\n") throw new Error(`an unterminated regular expression at ${start}`);
            if (source[i] === "\\") i++;
            else if (source[i] === "[") inClass = true;
            else if (source[i] === "]") inClass = false;
        }
        i++;
        while (/[a-z]/.test(source[i] ?? "")) i++;
        literal(start);
    };
    const template = () => {
        out += text(source[i++]);
        while (i < n && source[i] !== "`") {
            if (source[i] === "\\") { out += text(source.slice(i, i + 2)); i += 2; }
            else if (source[i] === "$" && source[i + 1] === "{") { out += "${"; i += 2; last = "{"; word = ""; code(true); out += "}"; i++; }
            else out += text(source[i++]);
        }
        out += text("`"); i++;
        last = "\""; word = "";
    };
    const code = (inPlaceholder) => {
        let depth = 0;
        while (i < n) {
            const c = source[i], next = source[i + 1];
            if (c === "/" && next === "/") { while (i < n && source[i] !== "\n") i++; }
            else if (c === "/" && next === "*") {
                const end = source.indexOf("*/", i + 2);
                if (end === -1) throw new Error(`an unterminated comment at ${i}`);
                out += " ";
                i = end + 2;
            }
            else if (c === "'" || c === "\"") string(c);
            else if (c === "`") template();
            else if (c === "/" && regexMayFollow()) regex();
            else {
                if (inPlaceholder && c === "{") depth++;
                if (inPlaceholder && c === "}") { if (depth === 0) return; depth--; }
                out += c;
                i++;
                if (!/\s/.test(c)) { word = /[\w$]/.test(c) ? (/[\w$]/.test(last) ? word + c : c) : ""; last = c; }
            }
        }
    };
    code(false);
    return out;
}

/**
 * The body of the listener `source` registers with `link.on("<event>", () => {`,
 * which must be there exactly once.
 */
function linkListener(source, event) {
    const opener = `link.on("${event}", () => {`;
    const start = source.indexOf(opener);
    assert.notEqual(start, -1, `no ${opener}`);
    assert.equal(source.indexOf(opener, start + 1), -1, `a second ${opener}`);
    let depth = 0;
    for (let i = start + opener.length - 1; i < source.length; i++) {
        if (source[i] === "{") depth++;
        else if (source[i] === "}" && --depth === 0) return source.slice(start + opener.length, i);
    }
    throw new Error(`could not brace-match ${opener}`);
}

/** The scripts under lib/ that the page loads: lib/rns and lib/shims, the
 *  old code no page imports now, are left out (they go once no test imports
 *  them). */
async function libScripts() {
    const lib = new URL("./lib/", import.meta.url);
    const scripts = (await readdir(lib, { recursive: true })).filter((f) => f.endsWith(".js") && !/^(?:rns|shims)\//.test(f));
    return { lib, scripts };
}

test("_sendDistroOutbox runs when rfed.link comes up and at no other time: the run after an accepted hello on a new link and the carrier's 'recovered' are its only callers, directly or through the hello's work", async () => {
    // Each call is one coming-up (_propComingUps) and lets every upload whose
    // failure was recorded before it go again, so a third caller would send
    // an upload again on the strength of its own failure (James, 2026-10-03;
    // DESIGN_PRINCIPLES §3, what a device owes its distro). Review of 74fbbcd
    // (RV2b): the test above checks only that the two calls are there, and a
    // third, on page resume, passed every test. Review of 9d45faa (RW2):
    // counting the flush's own name let a caller in one step away, through
    // the work that runs the flush every time; a propagation announce that
    // re-ran it while the link was up passed every test. So the work that
    // reaches the flush is pinned as the flush is, the two calls must sit
    // where they belong, and only the Link fires the two events. What this
    // cannot see is a call that never writes these names whole: one
    // assembled at run time ("_send" + "DistroOutbox") or found by
    // reflection.
    //
    // RFed version 3 (RFed.md §5.5): the link that comes up is rfed.link.
    // Its coming-up is the node's accepted hello on a new link: the
    // "up" listener of _ensureRfedLink says the hello and, only
    // once the node accepts it, calls _onRfedLinkEstablished, which takes
    // the hello as a new link's (_takeHello, comingUp true); the run after
    // it (_runAfterHello) flushes on a new link alone. A hello said again on
    // a link that is up (_rfedHelloAgain: the page's resume, the day-old
    // renewal) takes it with comingUp false, and flushes nothing. Its
    // recovery is a STALE link's "active" (lib/reticulum). Until then
    // the propagation link's "established" work (_onPropagationLinkEstablished)
    // and its "recovered" were the two.
    const code = withoutComments(app);
    // Only the comments are gone: what is left still parses, and keeps the
    // code's strings.
    const check = spawnSync(process.execPath, ["--input-type=module", "--check"], { input: code, encoding: "utf8" });
    assert.equal(check.status, 0, `app.js without its comments does not parse: ${check.stderr}`);
    assert.doesNotMatch(code, /NEVER REMOVE/);
    assert.match(code, /"it goes when rfed\.link is next up \(DESIGN_PRINCIPLES §3, the distro exception\)"/);
    assert.match(code, /\n {4}async _sendDistroOutbox\(link, trigger\) \{/);
    assert.equal(code.match(/_sendDistroOutbox/g).length, 3, "the method and its two calls: nothing else names it");

    // The hello's work: made, and reached from one place each.
    assert.match(code, /\n {4}async _runAfterHello\(link, hello, comingUp\) \{/);
    assert.equal(code.match(/_runAfterHello/g).length, 2, "the run and its one call, by _takeHello: nothing else names it, as it runs the flush");
    const run = extractMethod(code, "async _runAfterHello(link, hello, comingUp)");
    assert.equal(run.match(/_sendDistroOutbox/g)?.length, 1);
    assert.match(run, /if \(comingUp && !gone\(\)\) await this\._sendDistroOutbox\(link, "hello"\);/, "on a new link only, and only while that link is the one up");
    assert.equal(run.match(/\bcomingUp\b/g)?.length, 1, "comingUp: read once, by the flush");
    const take = extractMethod(code, "_takeHello(link, hello, comingUp)");
    assert.equal(take.match(/this\._runAfterHello\(next\.link, next\.hello, next\.comingUp\)/g)?.length, 1);
    assert.match(take, /this\._rfedHelloParked = \{ link, hello, comingUp: comingUp \|\| !!parked\?\.comingUp \};/,
        "a hello parked behind a run keeps a new link's coming-up: the newest hello runs, once");
    assert.match(take, /let next = \{ link, hello, comingUp \};/);
    assert.equal(take.match(/\bcomingUp\b/g)?.length, 5, "comingUp: parked, run, and nothing else");
    assert.deepEqual(sites(code, "_takeHello", members(code)), ["RnsClient._rfedHelloAgain", "RnsClient._onRfedLinkEstablished", "RnsClient._takeHello"],
        "a hello said again, and a new link's");
    assert.match(extractMethod(code, "async _rfedHelloAgain(link, trigger)"), /this\._takeHello\(link, hello, false\);/, "a hello said again is no coming-up");
    assert.match(extractMethod(code, "_onRfedLinkEstablished(key, link, hello)"), /this\._takeHello\(link, hello, true\);/, "a new link's is");
    assert.equal(code.match(/_onRfedLinkEstablished/g).length, 2, "the new link's work and its one call: nothing else names it, as it runs the flush");

    const ensure = extractMethod(code, "_ensureRfedLink()");
    assert.match(ensure, /\n {8}const link = this\._endpoint\.openLink\(destination\.hash, \{[^\n]*\}\);\n/, "the listeners are the new link's own");
    assert.equal(ensure.match(/_sendDistroOutbox/g)?.length, 1);
    assert.equal(ensure.match(/_onRfedLinkEstablished/g)?.length, 1);
    assert.match(linkListener(ensure, "up"),
        /link\.identify\(IdMgr\.id\)\.then\(\(\) => this\._sayHello\(link\)\)\.then\(\(hello\) => \{\s*if \(link\.state !== LinkState\.ACTIVE\) return;\s*if \(!hello\.ok\) \{[\s\S]*?link\.close\(\);\s*return;\s*\}\s*ready = true;\s*this\._rfedLinks\.set\(key, link\);[\s\S]*this\._onRfedLinkEstablished\(key, link, hello\);\s*\}\);/,
        "the new link's work runs from the link's \"up\" listener, once the node has accepted its hello, and never for a refused one");
    assert.equal(linkListener(ensure, "active").match(/this\._sendDistroOutbox\(link, "recovered"\);/g)?.length, 1,
        "the flush runs from the link's \"active\" listener (a STALE link that hears from its node again)");
    assert.match(linkListener(ensure, "active"), /^\s*if \(this\._rfedCarrier\(\) !== link\) return;/, "on the link that carries the outbox alone");
    // Nor does the propagation link run it: it is lib/lxmf's, and the page has none of its own.
    assert.doesNotMatch(code, /_establishPropagationLink|_onPropagationLinkEstablished/);

    // Only the Link fires "up" and "active" (lib/reticulum): once its
    // handshake completes, and when a STALE link hears from its peer. The
    // page fires no event of a link to run those listeners again, nor
    // reaches into them: it fires no event at all.
    const fired = [...code.matchAll(/\.\s*emit\s*(\?\.)?\s*\(\s*([^,)]*)/g)].map((m) => m[2].trim());
    assert.equal(fired.length, code.match(/\.\s*emit\b/g)?.length ?? 0, "every .emit in app.js is called, with its event named");
    assert.deepEqual(fired, [], "app.js fires no event of its own, so never a link's coming up");
    assert.doesNotMatch(code, /eventListenersMap|(?<!\bthis)\._listeners\b/, "nor reaches into a link's listeners (lib/reticulum's Emitter keeps them in _listeners; the page's stores keep their own, as this._listeners)");
    const { lib, scripts } = await libScripts();
    assert.ok(scripts.includes("distro_upload.js") && scripts.includes("reticulum/link.js") && scripts.includes("post/post_interface.js") && scripts.includes("rfed.js"));
    const work = /_sendDistroOutbox|_propComingUps|_onPropagationLinkEstablished|_runAfterHello|_takeHello|_onRfedLinkEstablished/;
    for (const file of scripts) {
        const source = withoutComments(await readFile(new URL(file, lib), "utf8"));
        // Nor does any other script of the page name the flush or the work.
        assert.doesNotMatch(source, work, `lib/${file}`);
        const comingUp = { up: source.match(/\bemit\(\s*["']up["']/g)?.length ?? 0,
                           active: source.match(/\bemit\(\s*["']active["']/g)?.length ?? 0 };
        assert.deepEqual(comingUp, file === "reticulum/link.js" ? { up: 1, active: 1 } : file === "post/post_interface.js" ? { up: 1, active: 0 } : { up: 0, active: 0 },
            `lib/${file} fires a link's coming up and recovery only where the Link comes up and recovers (the exchange's own "up" is the interface's: _followExchange)`);
    }
    for (const page of ["index.html", "debug.html", "debug-standalone.html"]) {
        assert.doesNotMatch(await readFile(new URL(`./${page}`, import.meta.url), "utf8"), work, page);
    }
});

/** How many times the global `pattern` matches `source`. */
const count = (source, pattern) => source.match(pattern)?.length ?? 0;

/**
 * The top-level statements of `code` (its comments out) and the members of
 * each top-level object and class, as { name, start, end }: a declaration
 * is named by what it declares, any other statement as "statement: " and
 * the first name it says ("statement: import", "statement: console.log"),
 * and a member, at four spaces in, as "Object.member". A member runs to the
 * next one, or to its object's end. Brackets are counted in the code's
 * shape (withoutComments with `blank`), so none of a string counts.
 */
function members(code) {
    const shape = withoutComments(code, true);
    assert.equal(shape.length, code.length, "the code's shape is the code, place for place");
    const spans = [];
    let depth = 0, top = null, member = null, at = 0;
    const end = (span, where) => { if (span) { span.end = where; spans.push(span); } return null; };
    for (const line of shape.split("\n")) {
        const said = code.slice(at, at + line.length);
        if (depth === 0 && /^\S/.test(line)) {
            member = end(member, at);
            end(top, at);
            const name = said.match(/^(?:export\s+(?:default\s+)?)?(?:(?:const|let|var)\s+|window\.|(?:async\s+)?function\s*\*?\s*|class\s+)([\w$]+)/)?.[1]
                ?? `statement: ${said.match(/^[\w$.]+/)?.[0] ?? said.trim()}`;
            const holds = /^(?:(?:export\s+)?(?:const|let|var)\s+[\w$]+|window\.[\w$]+)\s*=\s*\{$|^(?:export\s+(?:default\s+)?)?class\s/.test(said.trimEnd());
            top = { name, start: at, end: code.length, holds };
        } else if (depth === 1 && top?.holds && /^ {4}[\w$*]/.test(line)) {
            const name = said.match(/^ {4}(?:(?:async|get|set|static)\s+)*\*?([\w$]+)\s*[(:=]/)?.[1];
            if (name) { end(member, at); member = { name: `${top.name}.${name}`, start: at, end: code.length }; }
        }
        for (let i = 0; i < line.length; i++) {
            if (line[i] === "{") depth++;
            else if (line[i] === "}" && --depth === 0) member = end(member, at + i + 1);
        }
        at += line.length + 1;
    }
    end(member, code.length);
    end(top, code.length);
    return spans;
}

/**
 * Where each occurrence of `what` sits in `code` (its comments out): the
 * member around it, or the top-level statement (members, above). A name
 * (a string) is matched whole, in the code and in its strings alike, so a
 * computed call (this["name"]), a bound alias or a destructured one names
 * it too; a pattern is matched as it is.
 */
function sites(code, what, spans = members(code)) {
    const pattern = typeof what === "string" ? new RegExp(`(?<![\\w$])${what.replaceAll("$", "\\$")}(?![\\w$])`, "g") : what;
    return [...code.matchAll(pattern)].map((m) =>
        spans.filter((s) => s.start <= m.index && m.index < s.end).sort((a, b) => b.start - a.start)[0]?.name ?? "?");
}

/**
 * `code` (its comments out) whose top level members() can name: a classic
 * script that is one function run at once, `(function () {` … `})();` and
 * nothing else (lib/too_old.js), as that function's body, out of it and two
 * spaces less indented, so that a site in it is named by the function inside
 * that holds it; any other code as it is.
 */
function ownTopLevel(code) {
    const wrapped = code.match(/^\s*\(function \(\) \{\n([\s\S]*)\n\}\)\(\);\s*$/);
    if (!wrapped) return code;
    const body = wrapped[1].split("\n");
    assert.deepEqual(body.filter((line) => !/^(?: {2}|\s*$)/.test(line)), [], "the function's body, two spaces in");
    return body.map((line) => line.replace(/^ {1,2}/, "")).join("\n");
}

/** The text of the one member or top-level statement of `spans` called `name`. */
function memberText(code, spans, name) {
    const found = spans.filter((s) => s.name === name);
    assert.equal(found.length, 1, `one ${name}`);
    return code.slice(found[0].start, found[0].end);
}

/**
 * Where the session runs in the site's shared worker (LXMF_BEHAVIOUR.md
 * §11.1), a tab that is a window onto it has the session's methods run
 * there: SessionViewBridge.install makes each method SessionViewBridge.CALLS
 * names, in the tab, that same call sent to the worker whole (its name and
 * its arguments), and SessionWorker.call, which only the worker's host gives
 * a tab's call, runs that method on the session's data with those arguments
 * (a DM and a DM reaction with the session's own row of the contact the tab
 * named), and refuses any other. So a name written in CALLS, or in
 * SessionWorker.call's cases, is the same caller reaching the same method
 * through the tab's link to the worker, never a new one; and the worker runs
 * no method of RnsClient for a tab but those and setMaxStampCost, the
 * setting.
 */
function sessionForwarding(code, spans) {
    const member = (name) => memberText(code, spans, name);
    assert.match(member("SessionViewBridge.install"), /\n {8}for \(const name of this\.CALLS\) RnsClient\[name\] = \(\.\.\.args\) => view\.call\(`RnsClient\.\$\{name\}`, args\);\n/,
        "in a tab, a call of a name in CALLS is that call, sent to the worker whole");
    assert.deepEqual([...code.matchAll(/\bview\.call\(\s*([^,)]*)/g)].map((m) => m[1]),
        ["`RnsClient.${name}`", "\"Session.start\"", "\"Session.useHere\"", "\"RnsClient.setMaxStampCost\"", "`DistroManager.${name}`", "\"Session.reset\""],
        "what a tab asks of the worker: the methods CALLS names, the setting, the Distro identity, and the session's own start, lock and reset");
    // SessionWorker.call, run over a session whose RnsClient has every method (so only the call decides).
    const { CALLS } = build("SessionViewBridge", {});
    const ran = [];
    const RnsClient = new Proxy({}, { get: (_, name) => (...args) => { ran.push([name, args]); return { group: null }; } });
    const row = { destHash: "ab".repeat(16), publicKey: "the session's row" };
    const call = compile("call(path, args)", {
        RnsClient, SessionViewBridge: { CALLS }, ContactStore: { get: (hash) => (hash === row.destHash ? row : null) },
        DistroManager: {}, ActiveTab: {}, console: quiet,
    })({});
    const contactArgs = new Set(["sendMessage", "sendReaction"]);
    for (const name of [...CALLS, "setMaxStampCost"]) {
        ran.length = 0;
        call(`RnsClient.${name}`, contactArgs.has(name) ? [{ destHash: row.destHash, publicKey: "the tab's copy" }, "said", 1] : ["said", 1]);
        assert.deepEqual(ran, [[name, contactArgs.has(name) ? [row, "said", 1] : ["said", 1]]],
            `RnsClient.${name}: the same method, with the tab's arguments${contactArgs.has(name) ? " and the session's own row of the contact" : ""}`);
    }
    for (const name of ["_oweDistro", "_oweDistroMessage", "_uploadOwed", "_uploadForDistro", "_sendDistroOutbox", "_sendDistroNeverLeft",
        "_sendDistroSentCopy", "_sendDistroChannelSync", "_sendDistroGroupSync", "_syncChannelMembership", "_dispatchMessage", "_dispatchQueued",
        "_onExchangeRegistered", "_followExchange", "connect"]) {
        ran.length = 0;
        assert.throws(() => call(`RnsClient.${name}`, []), { message: `the session has no RnsClient.${name}` }, `RnsClient.${name}: refused`);
        assert.deepEqual(ran, [], `RnsClient.${name}: run nowhere`);
    }
    assert.deepEqual(sites(code, /\bthis\.call\(|\bSessionWorker\.call\(/g, spans), ["SessionWorker.start"],
        "the worker runs a tab's call, given it by its host, and nothing else calls it");
}

test("the per-entry upload (_uploadOwed) has today's three callers and no other, and the upload it makes (_uploadForDistro) that one: the coming-up pass, the user's own action (_oweDistro), and the exchange's return for what never left the device (_sendDistroNeverLeft); an upload is decided only where it is decided today", async () => {
    // _uploadOwed reads an entry's failure record only when a coming-up
    // pass calls it (`comingUp`). Called without one, it uploads at once
    // whatever the record says, which is right for its two other callers
    // alone: the user's own action, whose message is packed in that action
    // and so was never uploaded before; and the exchange's return, which
    // sends only a message whose last upload never left the device, nothing
    // of it sent and so no failure to hold it back (James, 2026-10-06;
    // below). Any other caller, or another way to reach one of these two,
    // would send an upload again on the
    // strength of its own failure alone. Verifier of 2683ea4 (RX1): the
    // test above pinned the pass's callers but not this one's, and an
    // lxmf.propagation announce that uploaded every owed entry through it
    // passed every test. So the three calls are pinned where they sit, and
    // so is everything that reaches each one:
    //   - the pass: its callers, by the test above;
    //   - the user's own action: _oweDistro, called only by
    //     _oweDistroMessage with the message it has just packed, which
    //     _sendDistroSentCopy (from a DM's dispatch; "a DM's dispatch sends
    //     the copy once" pins where), _sendDistroChannelSync (from
    //     _syncChannelMembership, from the user's joinChannel and
    //     leaveChannel) and _sendDistroGroupSync call;
    //     everything above those, up to the user's own click or key, by the
    //     test below (the verifier of b6c7f7f, R12 to R14: this pin stopped
    //     at those three, and the window's "online" dispatching every failed
    //     DM again, or leaving and joining every channel again, passed every
    //     test);
    //   - the exchange's return: _sendDistroNeverLeft, named in its own
    //     definition and in one call, in the "back" branch of
    //     _followExchange's "up" listener, which runs only for an "up" that
    //     follows a "down" (the page_resume and exchange_truth suites); it
    //     sends only a message _distroUnproved records as never left, and
    //     that record is made only for an upload whose request never left
    //     the device, which only DistroUploads.neverLeft decides, from the
    //     request's own failure alone (no interface, or its packet reported
    //     lost `unsent`: lib/reticulum, from the exchange's report); an
    //     upload begun for the message ends the
    //     record (_uploadOwed), so a loss after the packet left is a failure
    //     again and waits for the next coming-up. It arms no timer;
    //   - where an upload is decided, and its failure recorded so that it
    //     waits for the next coming-up: only by DistroUploads.lost, which
    //     the page calls for the node's refusal and for a request that
    //     failed by its own events (today among them the exchange's report
    //     that its packet was lost: lib/reticulum's failOnLost), and by
    //     DistroUploads.cut, for rfed.link's own close
    //     and for disconnect(). (This pinned what reached the third ruling's
    //     send on a replaced link's close, gone since rfed.link is never
    //     replaced while it is open.) The page closes an rfed.link only
    //     where today's closes are listed below; only the Link fires its
    //     "closed", and only the exchange its
    //     "lost". Every place the page and lib/ say close or lost (and lib/
    //     a link's coming-up or recovery) is pinned, and the page fires no
    //     event of its own, so a new close, loss report or coming-up is
    //     caught however it is written (an optional call such as
    //     link.close?.(), which the list of closes alone missed, an alias,
    //     a computed link["emit"](…)). Below the page, each is
    //     reached only from today's places: DistroUploads.cut from the page
    //     alone (the verifier of b6c7f7f, R6 to R8: a
    //     cut by the §1 watch, a STALE Link firing its close and the
    //     exchange reporting its queue lost on going down were each caught
    //     by another suite alone). Where a Link closes and when the exchange
    //     reports packets lost, and what it reports `unsent`, are the
    //     libraries' own now (lib/reticulum and lib/post: Reticulum-post's
    //     js/test/behaviour.test.js and post.test.js), no longer pinned here;
    //   - the upload itself: _uploadForDistro, called by _uploadOwed alone
    //     (the verifier of b6c7f7f, R15 to R17: a bound alias of it, run
    //     over every owed entry on the window's "online", skipped
    //     _uploadOwed and its failure record and passed every test; on an
    //     announce, it and a direct call were caught by other suites alone).
    // RFed version 3 (RFed.md §5.5): what the pass, the action and the
    // return send is Distro Sync on rfed.link (_rfedCarrier: the rfed.link
    // that is up), and the upload is the request /distro/sync, whose answer
    // decides it: `[true]` proves it; a refusal, or no answer, is a loss.
    // Until then it was an LXMF upload on the propagation link, decided by
    // a packet proof or a Resource's end. What this cannot see is a call
    // that never writes these names whole, as for the test above.
    const code = withoutComments(app);
    const method = (signature) => extractMethod(code, signature);
    const spans = members(code);

    // The per-entry upload, and its three calls.
    assert.match(code, /\n {4}async _uploadOwed\(link, entry, comingUp = null\) \{/);
    assert.equal(count(code, /_uploadOwed/g), 4, "the method and its three calls: nothing else names it");
    assert.deepEqual(sites(code, "_uploadOwed", spans), ["RnsClient._oweDistro", "RnsClient._sendDistroOutbox", "RnsClient._sendDistroNeverLeft", "RnsClient._uploadOwed"]);
    const pass = method("async _sendDistroOutbox(link, trigger)");
    assert.equal(count(pass, /_uploadOwed/g), 1);
    assert.match(pass, /if \(this\._unprovedSince\(entry, comingUp\)\) \{\s*console\.log\([^\n]*\);\s*continue;\s*\}\s*await this\._uploadOwed\(link, entry, comingUp\);/,
        "the coming-up pass leaves what failed since its coming-up, and hands that coming-up on, so the record is read again once the upload is built");
    assert.match(pass, /if \(this\._rfedCarrier\(\) !== link\) \{[^}]*return;\s*\}/, "and stops once the link it began on no longer carries the outbox");
    const owe = method("_oweDistro(entry)");
    assert.equal(count(owe, /_uploadOwed/g), 1);
    assert.match(owe, /const link = this\._rfedCarrier\(\);\s*if \(link\) \{\s*this\._uploadOwed\(link, entry\);\s*return;\s*\}/,
        "the user's own action goes at once while rfed.link is up");
    assert.match(method("_rfedCarrier()"), /^\s*const link = this\._rfedLinks\.get\("link"\);\s*return link\?\.state === LinkState\.ACTIVE \? link : null;\s*$/,
        "the carrier: rfed.link while it is ACTIVE, which it is only once the node accepted its hello (_ensureRfedLink)");
    // The exchange's return (James, 2026-10-06): an upload that never left the device is no failure, and goes when the
    // exchange is back, as well as at the next coming-up. It sends only what is recorded never left, still owed, with no
    // attempt open, on rfed.link while that is up; it is not a coming-up (it never names the pass, the failure
    // record or the count), and it arms no timer.
    const never = method("async _sendDistroNeverLeft(trigger)");
    assert.equal(count(never, /_uploadOwed/g), 1);
    assert.match(never, /^\s*const link = this\._rfedCarrier\(\);\s*if \(!this\._endpoint \|\| !ActiveTab\.held \|\| !link\) return;/,
        "only the tab holding the identity, and only on rfed.link while it is up: a link coming up sends these itself");
    assert.match(never, /const owed = DistroOutboxStore\.list\(\)\.filter\(\(entry\) => this\._distroUnproved\.neverLeft\(entry\)\);/,
        "what never left, and nothing else owed");
    assert.match(never, /if \(this\._rfedCarrier\(\) !== link\) \{[^}]*return;\s*\}\s*if \(!this\._distroUnproved\.neverLeft\(entry\) \|\| !this\._stillOwed\(entry\) \|\| this\._distroAttemptOpen\(entry, link\)\) continue;\s*await this\._uploadOwed\(link, entry\);/,
        "each checked again when its turn comes, and never one with an attempt open: no double send");
    assert.doesNotMatch(never, /setTimeout|setInterval|setImmediate|requestAnimationFrame|requestIdleCallback/, "an event, never a clock (DESIGN_PRINCIPLES §5)");
    assert.doesNotMatch(never, /_propComingUps|_unprovedSince|_distroUnproved\.(?:record|forget|clearNeverLeft|recordNeverLeft)\(|_sendDistroOutbox/,
        "not a coming-up: it counts none, releases no failure record and runs no pass");
    assert.equal(count(code, /_sendDistroNeverLeft/g), 2, "the method and its one call: nothing else names it");
    assert.match(method("_followExchange(iface)"), /if \(back\) \{\s*this\._onPageResume\("exchange back"\);\s*this\._sendDistroNeverLeft\("exchange back"\);\s*\}/,
        "the exchange's return, the interface's own up-edge after a down, and no page event");
    const upload = method("async _uploadOwed(link, entry, comingUp = null)");
    assert.equal(count(upload, /_uploadOwed/g), 0, "it never sends again itself");
    assert.match(upload, /\}, \(error\) => \{\s*landed\(\);\s*if \(upload\.settled === "never-left"\) \{\s*this\._distroOwedNeverLeft\(entry, error\);\s*return;\s*\}\s*this\._distroOwedOutcome\(entry, upload\.how, error\);\s*\}\);/,
        "on its upload's failure the outcome is said, and one that never left the device is said as no failure (James, 2026-10-06); nothing goes at once");
    // The upload itself: _uploadOwed builds the Distro Sync and hands it to _uploadForDistro, and nothing else does.
    assert.deepEqual(sites(code, "_uploadForDistro", spans), ["RnsClient._uploadOwed", "RnsClient._uploadForDistro"],
        "_uploadForDistro: made, and called by _uploadOwed alone, which reads the failure record");
    assert.equal(count(upload, /\bupload = this\._uploadForDistro\(link, syncData, entry\);/g), 1);

    // When this upload is decided, its failure is recorded, and nothing more.
    assert.match(upload, /upload\.onLost = unproved;\s*if \(upload\.settled === "lost"\) unproved\(\);\s*upload\.outcome\.then\(/,
        "the decision: given to the upload, and run for an upload decided before it left");
    assert.equal(count(code, /\bonLost\b/g), 1, "the page gives an upload its onLost once, and calls it nowhere");
    // An upload is decided never left (James, 2026-10-06) only by DistroUploads.neverLeft, which the page calls for a packet
    // the exchange reports `unsent` and for a request that could not leave the device; its record is made only by the
    // owner's onNeverLeft, which records no failure, and ended by an upload begun for the message and by forget().
    assert.equal(count(code, /\bonNeverLeft\b/g), 1, "the page gives an upload its onNeverLeft once, and calls it nowhere");
    assert.equal(count(upload, /upload\.onNeverLeft = neverLeft;/g), 1);
    assert.equal(count(code, /\.\s*neverLeft\s*\(/g), 4, "neverLeft: the upload's two decisions, and two reads of the record (the return's list and its check)");
    assert.equal(count(code, /_distroUploads\.neverLeft\(/g), 2, "decided in two places: the exchange's report that its packet never left, and a request that could not leave");
    assert.equal(count(code, /_distroUnproved\.recordNeverLeft\(/g), 1, "the record is made in one place: the upload's onNeverLeft");
    assert.equal(count(code, /_distroUnproved\.clearNeverLeft\(/g), 1, "and ended when an upload of the message begins");
    assert.match(upload, /^\s*const flight = \{ link, packed: entry\.packed \};\s*this\._distroOutboxInFlight\.set\(entry\.id, flight\);\s*this\._distroUnproved\.clearNeverLeft\(entry\);/,
        "ended as the attempt begins, whatever it comes to");
    assert.match(upload, /const neverLeft = \(\) => \{\s*if \(DistroOutboxStore\.get\(entry\.id\)\?\.packed === entry\.packed\) this\._distroUnproved\.recordNeverLeft\(entry\);\s*\};/,
        "recorded while this message is the one owed under its id, with no coming-up: a never-left upload is no failure");
    assert.equal(count(upload, /_distroOwedNeverLeft\(/g), 1, "a never-left upload is said as no failure, in one place");

    // An upload is decided by DistroUploads.lost and .cut, at today's five places.
    assert.equal(count(code, /_distroUploads/g), 11, "the field and its ten calls: no alias");
    assert.deepEqual(code.match(/\.\s*(?:lost|cut)\s*\(/g), [".lost(", ".lost(", ".lost(", ".cut(", ".cut("],
        "nothing else in the page is told .lost or .cut");
    // The exchange's loss report (James, 2026-10-04, 2026-10-06): the request of a Distro Sync keeps waiting for the
    // node's answer after it (lib/reticulum's failOnLost false, _requestKeptWhenLost), which watches its packet by its
    // hash once it is delivered as a packet (_lossWatch); the page's handler of the report (_onPacketsLost) tells that
    // watch, once, and the watch decides the upload: lost, or never left when the packet went into no request.
    assert.equal(count(code, /_onPacketsLost/g), 2, "the loss report's handler and its one call");
    assert.match(method("_followExchange(iface)"), /iface\.on\("lost", \(lost\) => \{\s*if \(current\(\)\) this\._onPacketsLost\(lost\);\s*\}\);/,
        "the loss report is the exchange's \"lost\"");
    assert.match(method("_onPacketsLost({ hashes = [], reason, unsent = [] })"),
        /for \(const hash of hashes\) \{\s*const heardLost = this\._lossWatch\.get\(hash\);\s*if \(!heardLost\) continue;\s*this\._lossWatch\.delete\(hash\);\s*heardLost\(\{ unsent: unsent\.includes\(hash\), reason \}\);\s*\}/,
        "each lost packet's watch is told once, and whether that packet never left");
    assert.deepEqual(sites(code, "_lossWatch", spans), ["RnsClient._lossWatch", "RnsClient._onPacketsLost", "RnsClient._onPacketsLost",
        "RnsClient._requestKeptWhenLost", "RnsClient._requestKeptWhenLost", "RnsClient._requestKeptWhenLost"],
        "the watches: made, told and taken out by the loss report, and set and forgotten by the request they watch, and nowhere else");
    // A channel post's publish is _publishChannelPost's: its first send's (sendChannelMessage), and that of one carried
    // on or sent again (LXMF_BEHAVIOUR.md §11.1).
    assert.deepEqual(sites(code, "_requestKeptWhenLost", spans), ["RnsClient._requestKeptWhenLost", "RnsClient._uploadForDistro", "RnsClient._publishChannelPost"],
        "a Distro Sync's request and a channel post's publish, and no other");
    const kept = method("_requestKeptWhenLost(link, path, data, options, heardLost)");
    assert.match(kept, /^\s*const request = link\.request\(path, data, \{ \.\.\.options, failOnLost: false \}\);/,
        "the request keeps waiting for the node's answer when its packet is reported lost");
    assert.match(kept, /request\.once\("delivered", \(\) => \{\s*if \(request\.sentAs !== "packet" \|\| !request\.packetHash\) return;\s*watched = toHex\(request\.packetHash\);\s*this\._lossWatch\.set\(watched, heardLost\);\s*\}\);[\s\S]*request\.response\.then\(forget, forget\);/,
        "its packet watched once it is handed on as a packet (a request Resource's own failure decides one sent as a Resource), and no longer once the answer settles it");
    const forDistro = method("_uploadForDistro(link, syncData, entry)");
    assert.equal(count(forDistro, /_distroUploads\.lost\(/g), 3);
    assert.match(forDistro, /^\s*if \(this\._rfedCarrier\(\) !== link\) return null;/, "nothing leaves on a link that no longer carries the outbox");
    assert.match(forDistro, /const upload = this\._distroUploads\.track\(label, link, "packet"\);[\s\S]*?const request = this\._requestKeptWhenLost\(link, Rfed\.PATH\.DISTRO_SYNC, msgpack\.raw\(data\), \{ watch: false \}, \(\{ unsent, reason \}\) => \{\s*if \(unsent\) this\._distroUploads\.neverLeft\(upload, `its packet never left: \$\{reason\}`\);\s*else this\._distroUploads\.lost\(upload, `its packet was lost \(\$\{reason\}\)`\);\s*\}\);/,
        "a request on the link checked to carry the outbox in the same task, its upload tracked on that link, with the upload's own §1 watch; "
        + "the exchange's loss report decides it while the request waits for the node's answer (James, 2026-10-04), and its report that the packet "
        + "never left is no loss (James, 2026-10-06)");
    assert.match(forDistro, /request\.once\("delivered", \(\) => \{\s*upload\.how = request\.sentAs \?\? upload\.how;\s*this\._distroUploads\.left\(upload\);\s*\}\);/,
        "the §1 watch starts when the node holds the request");
    assert.match(forDistro, /request\.response\.then\(\(\{ data: answer \}\) => \{\s*this\._heardOn\(link\);\s*const read = Rfed\.readAccepted\(answer\);\s*if \(read\.ok\) \{\s*this\._distroUploads\.proved\(upload\);\s*return;\s*\}\s*this\._distroUploads\.lost\(upload, `the node did not take it \(\$\{Rfed\.describe\(read\)\}\)`\);\s*this\._onDistroSyncRefused\(entry, read\);\s*\}, async \(error\) => \{\s*let cause = error\?\.code;\s*if \(cause === "failed" && request\.upload\?\.done\) cause = await request\.upload\.done\.then\(\(\) => cause, \(e\) => e\?\.code \?\? cause\);\s*if \(cause === "no-interface" \|\| \(cause === "lost" && error\.unsent\)\) \{\s*this\._distroUploads\.neverLeft\(upload, `its request never left: \$\{error\.message\}`\);\s*\} else \{\s*this\._distroUploads\.lost\(upload, `its request failed \(\$\{error\?\.message \?\? error\}\)`\);\s*\}\s*\}\);/,
        "the node's [true] proves it, also after a loss report (onLateProof); a refusal, decided before it is acted on (a close it makes would cut it as closed), "
        + "and no answer are losses (RFed.md §5.5); a request that never left the device is no loss (James, 2026-10-06), and one sent as a Resource "
        + "is read by its Resource's own failure: one whose first advertisement the interface refused never left (James, 2026-10-10)");
    const ensure = method("_ensureRfedLink()");
    assert.equal(count(linkListener(ensure, "closed"), /this\._distroUploads\.cut\("rfed\.link closed before the node answered it", link\);/g), 1,
        "rfed.link's own close (James, 2026-10-03, of the link that carried the outbox then)");
    const disconnect = method("disconnect()");
    assert.equal(count(disconnect, /this\._distroUploads\.cut\("the connection stopped before the RFed node answered it"\);/g), 1, "disconnect()");
    assert.match(disconnect, /this\._distroUploads\.cut\("the connection stopped before the RFed node answered it"\);[\s\S]*for \(const link of this\._rfedLinks\.values\(\)\) \{\s*try \{ link\.close\(\); \} catch\(e\) \{\}\s*\}\s*this\._rfedLinks\.clear\(\);/,
        "disconnect() decides every upload, closes rfed.link and lets go of it in one task, before the link's close runs");
    assert.doesNotMatch(disconnect, /\bawait\b|\.then\(/,
        "and in its cut's own task");
    assert.doesNotMatch(code, /_establishPropagationLink/, "no propagation link of the page's own decides a Distro Sync");

    // Nothing else closes an rfed.link, or fires a link's close or a loss report.
    assert.deepEqual([...code.matchAll(/([\w$]+(?:\.[\w$]+)*)\s*(?:\?\.|\.)\s*close\s*\(/g)].map((m) => m[1]),
        ["GroupStore", "link", "link", "link", "link", "link", "visit", "left", "left", "left", "left",
            "link", "link", "link", "link", "self", "self", "GroupStore", "GroupStore"],
        "today's closes: a group left on another device of the distro (GROUPS-DISTRO-DESIGN.md §11.2), an old-version node's rfed.link, "
        + "a hello not accepted on a new link and said again, a request refused no_identity or no_hello; home's held rfed.link once home "
        + "went quiet (a request on it unanswered within its own wait: _rfedRelinkIfQuiet, which links home again once it has closed); "
        + "the backup's (RFed.md §7.3): a link of its "
        + "own to the node the held link goes to now, the link held at a node left once the switch back "
        + "or the giving up has said the rest on it, a link of its own once its run ends; disconnect()'s links of their own, rfed.links and every link "
        + "the endpoint holds (lib/lxmf's, to peers and to the propagation node); the session's shared worker ending itself (LXMF_BEHAVIOUR.md "
        + "§11.1), after disconnect(), for another version and for Reset all; a group deleted from this device only (§8.7), and a group. "
        + "A close of rfed.link decides the Distro Syncs on it: only its own close may");
    // The worker's two: its own global scope's close (a shared worker's self), once disconnect() has run, and nothing else.
    const workerStart = memberText(code, spans, "SessionWorker.start");
    assert.match(workerStart, /try \{ await RnsClient\.disconnect\(\); \} catch \(e\) \{\}[\s\S]*?Session\.lock\.release\(\);\s*self\.close\(\);/,
        "another version: the session stops (disconnect()), then the worker ends");
    assert.match(memberText(code, spans, "SessionWorker.reset"), /try \{ await RnsClient\.disconnect\(\); \} catch \(e\) \{\}[\s\S]*?setTimeout\(\(\) => self\.close\(\), 0\);/,
        "Reset all: the session stops (disconnect()), then the worker ends");
    assert.equal(count(code, /\bself\.close\(/g), 2);
    assert.doesNotMatch(code, /\._linkClosed\b|\._teardown\b|\._close\(/, "the page never runs a link's close for it");
    // And every place the page says close or lost, or fires an event, so that a close of a link or a loss report
    // is new here however it is written: an optional call (link.close?.()), an alias, a computed name. Names are
    // read in the code (shape: its strings blanked), and the event names whole in its strings, so a log line that
    // says "emit" or "closed" is not one.
    const shape = withoutComments(code, true);
    assert.deepEqual(sites(shape, "close", spans), ["GroupStore.close", "RnsClient._closeGroupFromSync",
        "RnsClient._onRfedLinkAnnounce", "RnsClient._rfedOldVersion", "RnsClient._ensureRfedLink", "RnsClient._rfedHelloAgain", "RnsClient._closeRefusedRfedLink",
        "RnsClient._rfedRelinkIfQuiet", "RnsClient._rfedRetarget", "RnsClient._backupBack", "RnsClient._backupBack", "RnsClient._backupBack",
        "RnsClient._giveUpNode", "RnsClient._rfedVisit",
        "RnsClient.disconnect", "RnsClient.disconnect", "RnsClient.disconnect", "SessionWorker.start", "SessionWorker.reset",
        "App._deleteGroupFromDevice", "App._quitGroup",
        "App._renderSettingsModal", "App._renderSettingsModal", "App._renderIdentityModal", "App._renderIdentityModal"],
        "close in the page's code: the closes above (the backup's among them: a backup node of another version left, "
        + "the link held at a node left, a link of its own, RFed.md §7.3; home's held link gone quiet; the shared worker's end of itself), "
        + "a group's two closes, "
        + "and two dialogs' own close");
    assert.deepEqual(sites(code, /(["'`])(?:closed?|lost)\1/g, spans), ["RnsClient._followExchange", "RnsClient._dmPacketLost", "RnsClient._dmPacketLost",
        "RnsClient._uploadOwed", "RnsClient._uploadForDistro", "RnsClient._sendPacket", "RnsClient._ensureRfedLink", "RnsClient._onRfedLinkClosed",
        "RnsClient._rfedOpening"],
        "\"closed\", \"close\" and \"lost\": rfed.link's close listener (the one link whose close the page listens to), the loss report's listener, "
        + "a re-drive's reason, an upload's state, a lost DM said, two requests' and packets' failures read by their code (a DM's packet, a Distro Sync's "
        + "request), and the backup's reading of a link the exchange's loss closed (RFed.md §7.3)");
    assert.deepEqual([...sites(shape, "emit", spans), ...sites(code, /(["'`])emit\1/g, spans)], [],
        "the page fires no event of its own, so no link's coming-up, close or loss report, however it is written (link[\"emit\"](…) too)");
    const fired = [...code.matchAll(/\.\s*emit\s*(\?\.)?\s*\(\s*([^,)]*)/g)].map((m) => m[2].trim());
    assert.ok(fired.every((name) => !["\"close\"", "\"closed\"", "\"lost\""].includes(name)), `app.js fires no link's close and no loss report: ${fired.join(", ")}`);
    const { lib, scripts } = await libScripts();
    assert.ok(scripts.includes("distro_upload.js") && scripts.includes("reticulum/link.js") && scripts.includes("post/post_interface.js") && scripts.includes("rfed.js"));
    const libraries = /^(?:reticulum|post|lxmf)\//;
    const named = /_uploadOwed|_uploadForDistro|_oweDistro|_sendDistroSentCopy|_sendDistroChannelSync|_syncChannelMembership|_onPacketsLost|_distroUploads|_rfedCarrier|_lossWatch|_requestKeptWhenLost/;
    const closesAndLosses = {};
    for (const file of scripts) {
        const source = withoutComments(await readFile(new URL(file, lib), "utf8"));
        assert.doesNotMatch(source, named, `lib/${file}`);
        const reports = { lost: count(source, /\bemit\s*\(\s*["'`]lost["'`]/g), closed: count(source, /\bemit\s*\(\s*["'`]closed?["'`]/g) };
        assert.deepEqual(reports, file === "post/post_interface.js" || file === "reticulum/endpoint.js" ? { lost: 1, closed: 0 }
            : file === "reticulum/link.js" ? { lost: 0, closed: 1 } : { lost: 0, closed: 0 },
            `lib/${file}: only the exchange reports packets lost (and a sent packet hears of its own loss from that report: lib/reticulum's SentPacket), and only the Link fires its close`);
        if (libraries.test(file)) continue;
        const own = ownTopLevel(source);
        const fileSpans = members(own);
        const said = [...sites(withoutComments(own, true), "close", fileSpans), ...sites(own, /(["'`])(?:closed?|lost|up|active|established|recovered)\1/g, fileSpans)];
        if (said.length) closesAndLosses[file] = said;
    }
    assert.deepEqual(closesAndLosses, {
        "distro_upload.js": ["DistroUploads.proved", "DistroUploads.lost"],
        "kv_store.js": ["indexedDbKvBackend", "indexedDbKvBackend"],
        "session_boot.js": ["startTabSession", "sessionLock", "sessionLock"],
        "too_old.js": ["sessionKey", "sessionKey", "sessionKey", "sessionKey"],
    }, "the page's own scripts under lib/ say close, lost, up, active, established and recovered only where they do today: an upload's state; "
        + "and the session's (LXMF_BEHAVIOUR.md §11.1): its storage's IndexedDB database closed (lib/kv_store.js, and a tab's own once it joins "
        + "the shared worker), and the session lock's BroadcastChannel closed (lib/session_boot.js sessionLock); and that database closed "
        + "again by lib/too_old.js, once it has read the key there or found none (sessionKey, §11.2). "
        + "So none of them closes a link, or fires a link's close or coming-up or a loss report, however it is written. The libraries "
        + "(lib/reticulum, lib/post, lib/lxmf) fire those events only where counted above; where a Link closes and when the exchange "
        + "reports packets lost are their own tests' (Reticulum-post js/test/, lxmf-tests/)");
    const uploads = withoutComments(await readFile(new URL("distro_upload.js", lib), "utf8"));
    assert.equal(count(uploads, /\bonLost\b/g), 2, "an upload's onLost: made empty, and told only by lost()");
    assert.equal(count(uploads, /\bonNeverLeft\b/g), 2, "an upload's onNeverLeft: made empty, and told only by neverLeft()");
    assert.match(extractMethod(uploads, "neverLeft(upload, why)"), /upload\.reject\(new Error\(why\)\);\s*upload\.onNeverLeft\?\.\(\);/);
    assert.equal(count(uploads, /\bneverLeft\s*\(/g), 1, "neverLeft(): itself, and no call in lib/: the page decides it, from the request's failure");
    assert.match(extractMethod(uploads, "lost(upload, why)"), /upload\.reject\(new Error\(why\)\);\s*upload\.onLost\?\.\(\);/);
    assert.equal(count(uploads, /\blost\s*\(/g), 2, "lost(): itself, and cut()'s call");
    assert.match(extractMethod(uploads, "cut(why, link = null)"), /if \(this\.lost\(upload, why\)\) cut\+\+;/);
    assert.equal(count(uploads, /\bcut\s*\(/g), 1, "cut(): itself, called by the page alone (rfed.link's close and disconnect())");
    for (const page of ["index.html", "debug.html", "debug-standalone.html"]) {
        assert.doesNotMatch(await readFile(new URL(`./${page}`, import.meta.url), "utf8"), named, page);
    }

    // The user's own action: _oweDistro owes a message packed in that same call (_oweDistroMessage), from the user's join,
    // leave, DM or group action.
    assert.deepEqual(sites(code, "_oweDistro", spans), ["RnsClient._oweDistroMessage", "RnsClient._oweDistro"], "the method and its one call");
    assert.deepEqual(sites(code, "_oweDistroMessage", spans), ["RnsClient._sendDistroSentCopy", "RnsClient._oweDistroMessage", "RnsClient._sendDistroChannelSync", "RnsClient._sendDistroGroupSync"],
        "the packing of what is owed, and its three calls");
    assert.match(method("async _oweDistroMessage({ fields, title = \"\", content = \"\", label, entry })"),
        /^\s*const identity = DistroManager\.identity;\s*const distroHash = DistroManager\.lxmfDeliveryHash;\s*const distroKey = DistroManager\.pubKey;\s*const message = await packMessage\(\{\s*source: identity,\s*destinationHash: fromHex\(distroHash\),\s*sourceHash: fromHex\(distroHash\),[\s\S]*?\}\);\s*const packed = Buffer\.from\(message\.packed\);\s*const sealed = await this\._sealForDistroSync\(packed, label\);\s*this\._oweDistro\(\{\s*\.\.\.entry\(message, packed\),\s*distro: distroHash, distroKey, packed: packed\.toString\("base64"\),\s*\.\.\.sealed,\s*label,\s*\}\);/,
        "it owes the message it has just packed, as D to D, sealed for Distro Sync in the same write (both kinds: James, 2026-10-10, Q1), "
        + "under the distro it read before anything waited");
    for (const signature of ["async _sendDistroSentCopy(recipientHex, title, content, sent = null)", "_sendDistroChannelSync(op, ch, atMs)", "_sendDistroGroupSync(op, group, extra = null)"]) {
        assert.equal(count(method(signature), /this\._oweDistroMessage\(\{/g), 1, `${signature} owes one message, packed for it there`);
    }
    assert.equal(count(code, /_sendDistroSentCopy/g), 3, "made in a DM's dispatch and a DM reaction alone");
    assert.equal(count(method("async sendReaction(contact, record, emoji)"), /_sendDistroSentCopy/g), 1);
    assert.equal(count(method("async _dispatchMessage(contact, outMsg)"), /_sendDistroSentCopy/g), 1);
    assert.equal(count(code, /_sendDistroChannelSync/g), 2, "made for the user's own join or leave alone");
    const membership = method("_syncChannelMembership(op, ch)");
    assert.match(membership, /const atMs = ChannelMembershipStore\.stampLocal\(ch\.channelHash, op, Date\.now\(\)\);[\s\S]*this\._sendDistroChannelSync\(op, ch, atMs\);/,
        "each action stamped after any before it on the channel, so its message is a new one");
    assert.equal(count(membership, /_sendDistroChannelSync/g), 1);
    assert.equal(count(code, /_syncChannelMembership/g), 3, "the user's join and leave");
    assert.equal(count(method("async joinChannel(channelName)"), /this\._syncChannelMembership\("join", ch\);/g), 1);
    assert.equal(count(method("async leaveChannel(channelName)"), /this\._syncChannelMembership\("leave", ch\);/g), 1);
    // The group sync G (GROUPS-DISTRO-DESIGN.md §10.5-10.6): one per action of the user's, a create, an accept, a leave, a post or a reaction (REACTIONS-DESIGN.md §5.3).
    assert.equal(count(code, /_sendDistroGroupSync/g), 2, "made for the user's own group action alone");
    assert.equal(count(method("_syncGroupAction(op, groupId, extra = null)"), /this\._sendDistroGroupSync\(op, group, extra\);/g), 1);
    assert.deepEqual(sites(code, "_syncGroupAction", members(code)), ["RnsClient.sendGroupReaction", "RnsClient._syncGroupAction", "RnsClient._dispatchGroupMessage", "RnsClient.createGroup",
        "SessionViewBridge.CALLS", "App._acceptGroupInvite", "App._quitGroup"],
        "the user's reaction, post, create, accept and leave, and nothing else (in a tab that is a window onto the session's shared worker, "
        + "the accept's and the leave's call goes there whole: SessionViewBridge.CALLS)");
    sessionForwarding(code, spans);
});

test("Distro Sync (RFed.md §5.5): both kinds are sealed where they are packed, in the write that owes them; each send is built from those bytes, marked and stamped in one place, and sent as /distro/sync in one place", () => {
    // James, 2026-10-10 (Q1): both kinds are sealed once, so every send of
    // one carries the same bytes. RFed version 3: they go as Distro Sync,
    // the mark, the sealed message and LXMF's stamp over both at the RFed
    // node's cost less its flexibility (lib/rfed.js distroSyncMessage), on
    // rfed.link. Gone with it: the distro sync proof's gate
    // (_distroSyncProofGoes, the client gate of DISTRO-SYNC-PROOF-DESIGN.md
    // §5.4: a claim only for the configured RFed's own propagation node),
    // and the proof itself, made where the message was sealed (`syncSig`)
    // and sent as the upload's third element (_buildPropagationPacked's
    // sealed branch, syncClaimFor, buildSealedUpload, syncProofKept).
    const code = withoutComments(app);
    const method = (signature) => extractMethod(code, signature);
    const spans = members(code);
    assert.deepEqual(sites(code, "_sealForDistroSync", spans), ["RnsClient._oweDistroMessage", "RnsClient._sealForDistroSync"],
        "sealed where each kind is packed: _oweDistroMessage packs the sent-copy, the membership message and the group sync (GROUPS-DISTRO-DESIGN.md §10.5), and nothing else seals");
    assert.deepEqual(sites(code, "_oweDistroMessage", spans), ["RnsClient._sendDistroSentCopy", "RnsClient._oweDistroMessage", "RnsClient._sendDistroChannelSync", "RnsClient._sendDistroGroupSync"]);
    assert.deepEqual(sites(code, /\bsealForSync\(/g, spans), ["RnsClient._sealForDistroSync"], "one place seals");
    assert.match(method("async _sealForDistroSync(packed, label)"),
        /try \{\s*const \{ sealed \} = await sealForSync\(DistroManager\.identity, packed\);\s*return \{ sealed: sealed\.toString\("base64"\) \};\s*\} catch \(error\) \{\s*console\.error\([^\n]*\);\s*Harness\.error\("distro-sync-proof", error\);\s*return \{\};\s*\}/,
        "with D's key, and a failure is said as an error, recorded as a Harness error a staging stage counts, and owes the message as before");
    // What is gone: nothing of the distro sync proof is made, read or sent.
    assert.deepEqual(sites(code, /\b(?:_distroSyncProofGoes|syncClaimFor|buildSealedUpload|syncProofKept|syncSig)\b/g, spans), [],
        "nothing names the proof");
    assert.deepEqual(sites(code, /\b(?:_buildPropagationPacked|packUpload)\b/g, spans), [],
        "the LXMF upload is lib/lxmf's, and carries no sealed message and no proof: the page builds none of its own");

    // Built in one place, from the stored sealed bytes.
    assert.deepEqual(sites(code, "_buildDistroSync", spans), ["RnsClient._uploadOwed", "RnsClient._buildDistroSync"], "built where the upload is made");
    assert.match(method("async _uploadOwed(link, entry, comingUp = null)"), /const syncData = await this\._buildDistroSync\(entry, distroKey\);/);
    const build = method("async _buildDistroSync(entry, distroKey)");
    assert.match(build, /const stored = sGet\("rfedLxmfTerms"\);\s*const terms = this\._rfedLxmfTerms\s*\?\? \(stored\?\.node === this\._rfedNodeInUse\(\) && Number\.isInteger\(stored\.cost\) && Number\.isInteger\(stored\.flexibility\) \? stored : null\);\s*if \(!terms\) \{\s*this\._askRfedPropagationAnnounce\("Distro Sync"\);\s*throw new Error\([^\n]*\);\s*\}/,
        "at LXMF's terms at the RFed node in use (home, or the backup while it is activated: RFed.md §7.3), heard from its lxmf.propagation announce or kept for that node; with none, the announce is asked for and nothing is guessed");
    assert.match(build, /const sealed = await this\._distroSealed\(entry, distroKey\);\s*const cost = Rfed\.propagationAsks\(terms\);\s*const data = await Rfed\.distroSyncMessage\(sealed, cost, \(material, target\) => this\._computePropagationStamp\(material, target\)\);/,
        "the sealed message, marked and stamped with LXMF's stamper at the cost less the flexibility");
    assert.deepEqual(sites(code, /\bdistroSyncMessage\(/g, spans), ["RnsClient._buildDistroSync"], "one place marks and stamps");
    assert.deepEqual(sites(code, "_distroSealed", spans), ["RnsClient._buildDistroSync", "RnsClient._distroSealed"]);
    assert.match(method("_distroSealed(entry, distroKey)"),
        /if \(typeof entry\.sealed === "string" && entry\.sealed !== ""\) \{\s*const sealed = Buffer\.from\(entry\.sealed, "base64"\);\s*if \(sealed\.length > 16 && sealed\.toString\("base64"\) === entry\.sealed\) return sealed;\s*console\.error\([^\n]*\);\s*Harness\.error\("distro-sync-proof", [^\n]*\);\s*\}\s*const packed = Buffer\.from\(entry\.packed, "base64"\);\s*return Identity\.fromPublicKey\(Uint8Array\.from\(Buffer\.from\(distroKey, "hex"\)\)\)\s*\.then\(\(distro\) => distro\.encrypt\(packed\.subarray\(16\)\)\)\s*\.then\(\(encrypted\) => Buffer\.concat\(\[packed\.subarray\(0, 16\), Buffer\.from\(encrypted\)\]\)\);/,
        "the stored sealed bytes, never sealed again; broken ones are said and recorded, and the message is encrypted to its distro again; an entry owed before entries were sealed is encrypted at each send");

    // Sent in one place, as /distro/sync on the link that carries the outbox.
    assert.deepEqual(sites(code, /\bRfed\.distroSync\(/g, spans), ["RnsClient._uploadForDistro"]);
    assert.deepEqual(sites(code, /\bRfed\.PATH\.DISTRO_SYNC\b/g, spans), ["RnsClient._uploadForDistro"]);
    assert.match(method("_uploadForDistro(link, syncData, entry)"),
        /const request = this\._requestKeptWhenLost\(link, Rfed\.PATH\.DISTRO_SYNC, msgpack\.raw\(data\), \{ watch: false \}, \(\{ unsent, reason \}\) => \{[\s\S]*?\}\);\s*request\.once\("delivered", \(\) => \{\s*upload\.how = request\.sentAs \?\? upload\.how;\s*this\._distroUploads\.left\(upload\);\s*\}\);/,
        "its own §1 watch from the moment the node holds it (its \"delivered\"), and a lost packet decided by the page while the request waits for the node's answer");
    assert.match(method("_requestKeptWhenLost(link, path, data, options, heardLost)"), /const request = link\.request\(path, data, \{ \.\.\.options, failOnLost: false \}\);/,
        "the request is kept when its packet is reported lost (lib/reticulum's failOnLost false, as lib/rns's keepWhenLost)");
    assert.deepEqual(sites(code, "_onDistroSyncRefused", spans), ["RnsClient._uploadForDistro", "RnsClient._onDistroSyncRefused"]);
    assert.match(method("_onDistroSyncRefused(entry, read)"),
        /if \(Rfed\.isRefused\(read, Rfed\.REASON\.STAMP_INVALID\)\) \{\s*this\._askRfedPropagationAnnounce\([^\n]*\);\s*\} else if \(Rfed\.isRefused\(read, Rfed\.REASON\.NOT_REGISTERED\)\) \{\s*if \(DistroManager\.has && DistroManager\.lxmfDeliveryHash === entry\.distro\) \{[^}]*this\._registerDistro\(\);\s*\} else \{[\s\S]*?\}\s*\} else \{\s*this\._rfedRefusalClosesLink\(read, [^\n]*\);\s*\}/,
        "a refusal acted on: stamp_invalid, not_registered under the distro held, no_identity or no_hello (RFed.md §3.1, §5.5)");
});

test("what reaches the user's own action (_oweDistro) begins with the user and nothing else: a DM from the composer, a join from the channel form, a leave from the channel's Leave button, the test harness's send, join and leave, and a DM sent before the exchange first registered", async () => {
    // _oweDistro uploads at once while rfed.link is up and reads
    // no failure record, which is right only for a message the user's own
    // action has just packed (the test above pins its callers, each
    // owing the message it has just packed). The verifier of b6c7f7f (R12
    // to R14, R5): that pin stopped at a DM's dispatch, joinChannel and
    // leaveChannel, so the window's "online" dispatching every failed DM
    // again (by name, or through a bound alias of _dispatchMessage), or
    // leaving and joining every channel again, passed every test, and so did
    // debug.html naming _dispatchMessage. Each would owe the distro a new
    // message on the strength of a failure alone, with the user doing
    // nothing. So everything above those callers is pinned here, every
    // place each name is written, up to where it begins:
    //   - a DM: the composer's send button and Enter key, in the DM, group
    //     and channel views (App.sendMessage sends what the composer holds,
    //     and a DM only to the open chat's contact), the harness's send, and
    //     _dispatchQueued, which sends once each DM the user sent before the
    //     exchange first registered after a connect: only sendMessage queues
    //     a DM for it ("init"), and only disconnect() makes it wait again;
    //   - a join: the channel form's Join button and Enter key, and the
    //     harness's joinChannel;
    //   - a leave: the channel's Leave button, once confirmed, and the
    //     harness's leaveChannel.
    // The harness (window.RetichatTest) is the staging tests' hand on the
    // page, acting as the user: nothing in the page calls it, no script
    // under lib/ reaches the page's objects, and the pages reach none of
    // this (debug.html reads the harness's events, identity, distro and
    // ready, and nothing else). The page clicks none of its own controls
    // but the attachment picker's hidden file input, and fires no DOM
    // event; h() makes each on… property a listener of that event. And the
    // bytes an upload sends come only from what is owed: the one outbox,
    // the attempts in flight and the failure records, each read where it is
    // read today, the outbox's storage key named by lib/distro_outbox.js
    // alone. What this cannot see is a name assembled at run time or found
    // by reflection, as for the tests above.
    const code = withoutComments(app);
    const spans = members(code);
    const at = (what) => sites(code, what, spans);
    const member = (name) => memberText(code, spans, name);

    // Every place each name is written, in the code or in a string. In a tab that is a window onto the session in the
    // site's shared worker (LXMF_BEHAVIOUR.md §11.1), the user's DM, reaction, join and leave are the same call sent
    // there whole (SessionViewBridge.CALLS) and run there as they are called (SessionWorker.call): sessionForwarding,
    // below. The outbox is also one of the session's stores by name (SESSION_STORES), read again in a tab
    // (SessionViewBridge._reloadStores): below.
    const places = {
        _oweDistro: ["RnsClient._oweDistroMessage", "RnsClient._oweDistro"],
        _oweDistroMessage: ["RnsClient._sendDistroSentCopy", "RnsClient._oweDistroMessage", "RnsClient._sendDistroChannelSync", "RnsClient._sendDistroGroupSync"],
        _sendDistroSentCopy: ["RnsClient.sendReaction", "RnsClient._dispatchMessage", "RnsClient._sendDistroSentCopy"],
        _sendDistroChannelSync: ["RnsClient._syncChannelMembership", "RnsClient._sendDistroChannelSync"],
        // Send again (LXMF_BEHAVIOUR.md §11.1): the user's own action on an unconfirmed DM, the bubble's button, run
        // in the session (SessionViewBridge.CALLS) as a tab asked it: below.
        _dispatchMessage: ["RnsClient.sendMessage", "RnsClient._dispatchMessage", "RnsClient.sendAgain", "RnsClient._dispatchQueued"],
        sendAgain: ["RnsClient.sendAgain", "SessionViewBridge.CALLS", "App._sendAgain"],
        _sendAgain: ["App._buildUnconfirmed", "App._sendAgain"],
        _buildUnconfirmed: ["App._buildMsgBubble", "App._buildUnconfirmed", "App._updateMsgStatusDOM"],
        sendMessage: ["RnsClient.sendMessage", "SessionWorker.call", "SessionViewBridge.CALLS", "App._buildDmChatView", "App._buildGroupChatView", "App._buildChannelChatView",
            "App._composerKeydown", "App.sendMessage", "App.sendMessage", "RetichatTest.send"],
        _composerKeydown: ["App._buildDmChatView", "App._buildGroupChatView", "App._buildChannelChatView", "App._composerKeydown"],
        _dispatchQueued: ["RnsClient._dispatchQueued", "RnsClient._onExchangeRegistered"],
        _onExchangeRegistered: ["RnsClient._followExchange", "RnsClient._onExchangeRegistered"],
        _followExchange: ["RnsClient._followExchange", "RnsClient.connect"],
        _syncChannelMembership: ["RnsClient._syncChannelMembership", "RnsClient.joinChannel", "RnsClient.leaveChannel"],
        joinChannel: ["RnsClient.joinChannel", "SessionViewBridge.CALLS", "App._renderChannelForm", "RetichatTest.joinChannel", "RetichatTest.joinChannel", "RetichatTest.help"],
        leaveChannel: ["RnsClient.leaveChannel", "SessionViewBridge.CALLS", "App._renderChannelInfoModal", "RetichatTest.leaveChannel", "RetichatTest.leaveChannel", "RetichatTest.help"],
        doJoin: ["App._renderChannelForm", "App._renderChannelForm", "App._renderChannelForm"],
        RetichatTest: ["RetichatTest", "RetichatTest.help", "statement: console.log", "statement: console.log"],
        DistroOutboxStore: ["DistroOutboxStore", "RnsClient._oweDistro", "RnsClient._oweDistro", "RnsClient._sendDistroOutbox",
            "RnsClient._sendDistroNeverLeft", "RnsClient._uploadOwed", "RnsClient._uploadOwed", "RnsClient._uploadOwed",
            "RnsClient._uploadOwed", "RnsClient._stillOwed", "RnsClient._dropMembershipOwedToOtherDistros", "SESSION_STORES",
            "SessionViewBridge._reloadStores", "RetichatTest.distroOwed"],
        DistroOutbox: ["statement: import", "DistroOutboxStore", "SessionViewBridge._reloadStores"],
        _distroOutboxInFlight: ["RnsClient._distroOutboxInFlight", "RnsClient._distroAttemptOpen", "RnsClient._uploadOwed",
            "RnsClient._uploadOwed", "RnsClient._uploadOwed", "RnsClient._dropMembershipOwedToOtherDistros"],
        _distroUnproved: ["RnsClient._distroUnproved", "RnsClient._oweDistro", "RnsClient._sendDistroNeverLeft", "RnsClient._sendDistroNeverLeft",
            "RnsClient._unprovedSince", "RnsClient._uploadOwed", "RnsClient._uploadOwed", "RnsClient._uploadOwed", "RnsClient._uploadOwed",
            "RnsClient._dropMembershipOwedToOtherDistros"],
        _sendDistroNeverLeft: ["RnsClient._followExchange", "RnsClient._sendDistroNeverLeft"],
        // A DM reaction (REACTIONS-DESIGN.md §2) and a Group reaction (§4): the user's tap on a quick reaction in a
        // message's menu, and nothing else.
        sendReaction: ["RnsClient.sendReaction", "SessionWorker.call", "SessionViewBridge.CALLS", "App._react"],
        sendGroupReaction: ["RnsClient.sendGroupReaction", "SessionViewBridge.CALLS", "App._react"],
        _react: ["App._toggleMessageMenu", "App._react"],
        _toggleMessageMenu: ["App._buildMessageActions", "App._toggleMessageMenu"],
    };
    for (const [name, where] of Object.entries(places)) assert.deepEqual(at(name), where, `${name}: written where it is today, and nowhere else`);
    sessionForwarding(code, spans);
    // The outbox by name: a store call a tab made that wrote its own copy is run again, the same call, on the
    // session's data (SessionWorker.run), and the tab's copy is read again from the storage the worker keeps current.
    // No tab owes the outbox itself: in a tab, the user's actions above are the worker's (CALLS), and what keeps the
    // outbox in step with the Distro does nothing there (SessionViewBridge.install).
    assert.match(member("SessionWorker.run"), /^ {4}run\(path, args\) \{\s*const \[name, method\] = path\.split\("\."\);\s*const store = SESSION_STORES\[name\];\s*if \(typeof store\?\.\[method\] !== "function"\) throw new Error\([^\n]*\);\s*store\[method\]\(\.\.\.args\);\s*\},\s*$/,
        "a tab's store call, the same call on the session's data, and nothing else");
    assert.match(member("SessionViewBridge._wrapStores"), /if \(localStorage\.writes !== before\) \{\s*try \{\s*view\.run\(`\$\{storeName\}\.\$\{method\}`, args\);/,
        "sent from a tab only once the call wrote its copy");
    assert.deepEqual(at(/\b(?:this|view)\.run\(/g), ["SessionWorker.start", "SessionViewBridge._wrapStores"], "and nothing else runs one");
    assert.match(member("SessionViewBridge.install"), /for \(const name of \["_dropMembershipOwedToOtherDistros", "_onDistroChangedForGroups", "_onDistroChangedForStamp", "_backupInStep"\]\) RnsClient\[name\] = \(\) => \{\};/);
    assert.match(member("SessionViewBridge._reloadStores"), /Object\.assign\(DistroOutboxStore, new DistroOutbox\(nameStorage\)\);/, "a tab's copy, read again");

    // Send again: the click of the button an unconfirmed send's bubble shows (App._buildUnconfirmed), and the one call
    // it makes, for the open chat and that record; RnsClient.sendAgain sends nothing but a record stored unconfirmed.
    assert.match(member("App._buildUnconfirmed"),
        /h\("button", \{ className: "msg-send-again", type: "button", onClick: \(e\) => \{\s*e\.stopPropagation\(\);\s*this\._sendAgain\(m\.id, e\.currentTarget\);\s*\} \}, "Send again"\)/);
    assert.equal(count(member("App._sendAgain"), /RnsClient\.sendAgain\(this\.state\.activeHash, messageId\)/g), 1);
    assert.match(member("RnsClient.sendAgain"), /if \(record\?\.dir !== "out" \|\| record\.status !== UNCONFIRMED\) throw new Error\(/,
        "nothing but a send the user sees unconfirmed");
    assert.equal(count(member("RnsClient.sendAgain"), /this\._dispatchMessage\(/g), 1);

    // A reaction: the react button's click opens the menu, whose quick reactions are clicks; the reactions in a
    // bubble's footer take none.
    assert.match(member("App._buildMessageActions"), /onClick: \(e\) => this\._toggleMessageMenu\(e, m\.id, text\),/);
    assert.match(member("App._toggleMessageMenu"), /onClick: \(ev\) => \{ ev\.stopPropagation\(\); this\._react\(msgId, emoji === held \? "" : emoji\); \},/);
    assert.doesNotMatch(member("App._buildReactionMarks"), /onClick/);

    // A DM: the composer's Enter key and send button in each chat view, the harness's send, and App.sendMessage's
    // one call, with what the composer holds, to the open chat's contact.
    for (const view of ["App._buildDmChatView", "App._buildGroupChatView", "App._buildChannelChatView"]) {
        const built = member(view);
        assert.match(built, /h\("textarea", \{\s*id: "composer-input",(?:\s*\w+: [^\n]*,)*?\s*onKeydown: \(e\) => this\._composerKeydown\(e\),/, `${view}: the composer's keys`);
        assert.match(built, /h\("button", \{\s*className: "btn-send",(?:\s*disabled: !c\.publicKey,)?\s*onClick: \(\) => this\.sendMessage\(\),\s*\}/, `${view}: the send button's click`);
    }
    assert.match(member("App._composerKeydown"), /^ {4}_composerKeydown\(e\) \{\s*if \(!enterSends\(e, [^\n]*\)\) return;\s*e\.preventDefault\(\);\s*this\.sendMessage\(\);\s*\},\s*$/,
        "Enter, as lib/message_text.js enterSends decides it, and nothing else");
    const composer = member("App.sendMessage");
    assert.match(composer, /const ta = document\.getElementById\("composer-input"\);[\s\S]*const content = ta\.value\.trim\(\);/);
    assert.match(composer, /const c = ContactStore\.get\(this\.state\.activeHash\);[\s\S]*RnsClient\.sendMessage\(c, content, attachments\);/);
    assert.match(member("RetichatTest.send"), /const stored = RnsClient\.sendMessage\(contact, content \|\| 'E2E test ' \+ Date\.now\(\)\);/);
    assert.equal(count(member("RnsClient.sendMessage"), /this\._dispatchMessage\(contact, outMsg\)\.catch\(/g), 1);

    // A DM the user sent before the exchange first registered after a connect: sent once, at that registration.
    assert.match(member("RnsClient._onExchangeRegistered"), /if \(!this\._initialized\) \{\s*this\._initialized = true;\s*this\._dispatchQueued\(\);\s*\}/);
    assert.match(member("RnsClient._followExchange"), /iface\.on\("registered", \(\) => \{\s*if \(current\(\)\) this\._onExchangeRegistered\(\);\s*\}\);/);
    assert.match(member("RnsClient.connect"), /\n {8}this\._followExchange\(iface\);\n/, "the exchange connect() makes, once");
    const initialized = /\b_initialized\s*(?::|=(?!=))\s*(\w+)/g;
    assert.deepEqual(at(initialized), ["RnsClient._initialized", "RnsClient._onExchangeRegistered", "RnsClient.disconnect"],
        "_initialized: set where it is today, and nowhere else");
    assert.deepEqual([...code.matchAll(initialized)].map((m) => m[1]), ["false", "true", "false"],
        "set at the first registration, and made to wait again by disconnect() alone");
    // (SessionViewBridge._wrapStores names a store's own init, which it leaves as it is: no message waits there.)
    assert.match(member("SessionViewBridge._wrapStores"), /const skip = new Set\(\["constructor", "init", "onChange", "_notify"\]\);/);
    // _dispatchQueued's own: a DM the user sent whose stamp the session's stop cut off (LXMF_BEHAVIOUR.md §11.1), an
    // outgoing one still waiting for its stamp that no stamp of this session's is being made for, is carried on,
    // marked resumed, as the same message; what it owes the Distro is "a DM carried on after the session stopped in
    // its stamp" above: one sent copy in all. Only _dispatchMessage reads that mark.
    // One that had gone out already (a copy waiting for a later stamp: `wentOut`, §11.1) is never sent again by itself:
    // _decideStoppedSends made it unconfirmed at the connect before.
    assert.match(member("RnsClient._dispatchQueued"), /const waiting = \(msg\.status === "queued" && msg\.waitFor === "stamp"\) \|\| \(msg\.status === "sending" && msg\.stamping\);\s*if \(msg\.dir !== "out" \|\| !waiting \|\| msg\.wentOut === true \|\| this\._stampingSends\.has\(msg\.id\)\) continue;\s*MsgStore\.update\(contact\.destHash, msg\.id, \{ status: "queued", waitFor: "init", stamping: false, resumed: true \}\);/,
        "a DM caught in its stamp, carried on and marked so; none that had gone out");
    // Send again marks it too (LXMF_BEHAVIOUR.md §11.1: the same message, its hash the one it first went with), as
    // lib/unconfirmed.js's decision for a DM of a stopped session that had not gone out does (_decideStoppedSends).
    assert.deepEqual([...new Set(at("resumed"))], ["RnsClient._dispatchMessage", "RnsClient.sendAgain", "RnsClient._dispatchQueued"],
        "marked there and by Send again, read and cleared in the dispatch alone");
    assert.equal(count(member("RnsClient._dispatchQueued"), /\bresumed\b/g), 1);
    // And as Send again, the user's own, queues one before the exchange first registered (a Group post and a DM:
    // LXMF_BEHAVIOUR.md §11.1).
    assert.deepEqual(at(/(["'`])init\1/g), ["RnsClient.sendMessage", "RnsClient.sendAgain", "RnsClient.sendAgain", "RnsClient._dispatchQueued",
        "RnsClient._dispatchQueued", "RnsClient.sendGroupMessage", "SessionViewBridge._wrapStores"],
        "a DM waits for the registration only as sendMessage or Send again queues it, or as _dispatchQueued carries on one caught in its stamp (a group message has no copy)");
    assert.match(member("RnsClient.sendAgain"), /if \(!this\._initialized\) \{\s*MsgStore\.update\(conversationHash, record\.id, \{ \.\.\.again, status: "queued", waitFor: "init" \}\);/,
        "Send again before the registration: the DM queued, as sendMessage queues one");
    assert.match(member("RnsClient.sendMessage"), /if \(!this\._initialized\) \{\s*const queued = MsgStore\.add\(contact\.destHash, \{\s*dir: "out", content, status: "queued", waitFor: "init",/);
    assert.match(member("RnsClient._dispatchQueued"), /MsgStore\.update\(contact\.destHash, msg\.id, \{ waitFor: null \}\);\s*this\._dispatchMessage\(contact, msg\)\.catch\(/,
        "a queued DM waits no more before it goes, so it goes once");

    // A join: the channel form's Join button and Enter key. A leave: the channel's Leave button, once confirmed.
    // And the harness's join and leave, one call each; no member of the harness calls its send.
    const form = member("App._renderChannelForm");
    assert.match(form, /const doJoin = \(\) => \{\s*if \(!inp\) return;\s*const v = validateChannelName\(inp\.value, mode\(\)\);\s*if \(!v\.ok\) \{ refresh\(\); return; \}\s*RnsClient\.joinChannel\(v\.name\)\.then\(/);
    assert.match(form, /onKeydown: \(e\) => \{ if \(e\.key === "Enter"\) doJoin\(\); \},/);
    assert.match(form, /joinBtn = h\("button", \{ className: "btn btn-primary btn-block", onClick: doJoin,/);
    assert.match(member("App._renderChannelInfoModal"), /onClick: \(\) => \{\s*if \(!confirm\(`Leave #\$\{ch\.channelName\}\?`\)\) return;\s*RnsClient\.leaveChannel\(ch\.channelName\)\.then\(/);
    assert.match(member("RetichatTest.joinChannel"), /^ {4}joinChannel\(name\) \{ return RnsClient\.joinChannel\(name\)\.then\(/);
    assert.match(member("RetichatTest.leaveChannel"), /^ {4}leaveChannel\(name\) \{ return RnsClient\.leaveChannel\(name\)\.then\(\(\) => true\); \},/);
    assert.deepEqual(at("send").filter((where) => where.startsWith("RetichatTest")), ["RetichatTest.help", "RetichatTest.help", "RetichatTest.send"],
        "the harness's send, and its help's two words for it");

    // The page clicks none of its own controls but the attachment picker's file input, and fires no DOM event;
    // h() makes each on… property its element's listener of that event.
    assert.deepEqual(at(/\.\s*click\s*\(/g), ["App._pickAttachments"], "the page clicks the attachment picker's file input, and nothing else");
    assert.doesNotMatch(code, /\bdispatchEvent\b|\brequestSubmit\b|\bnew\s+(?:Keyboard|Mouse|Pointer|Submit|Input|Focus|UI|Custom)?Event\s*\(/);
    const h = member("h");
    assert.match(h, /else if \(k\.startsWith\("on"\) && typeof v === "function"\) el\.addEventListener\(k\.slice\(2\)\.toLowerCase\(\), v\);\n/);
    assert.equal(count(h, /addEventListener/g), 1, "and no other listener");
    assert.doesNotMatch(code, /distro_outbox_v1/, "the outbox's storage is read through DistroOutboxStore alone");

    // Nor does a script under lib/ or a page: lib/ reaches no object of the page; index.html loads app.js and,
    // before it, lib/too_old.js (the page for a browser that cannot run Retichat at all) and lib/browser_check.js
    // (whether this browser can run it, LXMF_BEHAVIOUR.md §11.2), and nothing else; debug-standalone.html not even
    // app.js (its console has its own stack), and debug.html reads the harness alone.
    const named = /\bsendReaction\b|\bsendGroupReaction\b|_sendDistroSentCopy|_sendDistroChannelSync|_dispatchMessage|_dispatchQueued|_onExchangeRegistered|_followExchange|_composerKeydown|\bsendMessage\b|\bjoinChannel\b|\bleaveChannel\b|_syncChannelMembership|DistroOutboxStore|_distroOutboxInFlight|_distroUnproved|_sendDistroNeverLeft|_oweDistro/;
    const { lib, scripts } = await libScripts();
    assert.ok(scripts.includes("distro_outbox.js") && scripts.includes("message_text.js") && scripts.includes("browser_check.js"));
    for (const file of scripts) {
        const source = withoutComments(await readFile(new URL(file, lib), "utf8"));
        assert.doesNotMatch(source, named, `lib/${file}`);
        assert.doesNotMatch(source, /\b(?:RetichatTest|Debug|RnsClient|App)\b/, `lib/${file} reaches no object of the page`);
        assert.equal(count(source, /distro_outbox_v1/g), file === "distro_outbox.js" ? 1 : 0, `lib/${file}: the outbox's storage key is lib/distro_outbox.js's`);
    }
    const page = (name) => readFile(new URL(`./${name}`, import.meta.url), "utf8");
    const [index, debug, standalone] = await Promise.all(["index.html", "debug.html", "debug-standalone.html"].map(page));
    for (const [name, html] of [["index.html", index], ["debug.html", debug], ["debug-standalone.html", standalone]]) {
        assert.doesNotMatch(html, named, name);
        assert.doesNotMatch(html, /distro_outbox_v1/, name);
    }
    assert.deepEqual(index.match(/<script\b[^>]*>/g),
        ["<script type=\"importmap\">", "<script src=\"lib/too_old.js\" defer>", "<script type=\"module\" src=\"lib/browser_check.js\">", "<script type=\"module\" src=\"app.js\">"],
        "index.html: the import map, lib/too_old.js, lib/browser_check.js and app.js");
    // lib/too_old.js, a classic script, loads nothing: with what its strings say blanked, no `import` and no
    // importScripts. lib/browser_check.js loads one module, and only as it runs: no import declaration and no
    // `export … from`, and one `import`, the import() of lib/reticulum's crypto (lib/reticulum/crypto.js, which
    // app.js's graph holds too), whose curves() it asks for; that loads the curve library (lib/reticulum/vendor/)
    // only where WebCrypto lacks a curve. So the page's scripts besides app.js's graph are those two files and what
    // lib/reticulum's crypto loads, all under lib/, which the loop above checks as it checks every script there.
    const tooOld = withoutComments(await readFile(new URL("too_old.js", lib), "utf8"), true);
    assert.doesNotMatch(tooOld, /\bimport\b|\bimportScripts\b/, "lib/too_old.js imports nothing");
    const checkCode = withoutComments(await readFile(new URL("browser_check.js", lib), "utf8"));
    const check = withoutComments(checkCode, true);
    assert.equal(count(check, /\bimport\b/g), 1, "lib/browser_check.js: one import (a declaration, import() or import.meta), and no other");
    assert.match(checkCode.slice(check.search(/\bimport\b/)), /^import\('\.\/reticulum\/crypto\.js'\)/,
        "and that one the import() of lib/reticulum's crypto");
    assert.doesNotMatch(check, /\bexport\s*(?:\*|\{[^}]*\}\s*from\b)/, "lib/browser_check.js re-exports nothing");
    assert.doesNotMatch(standalone, /app\.js|RetichatTest/, "debug-standalone.html loads no app.js");
    assert.deepEqual(debug.match(/<script\b[^>]*>/g), ["<script type=\"importmap\">", "<script>", "<script type=\"module\" src=\"app.js\">", "<script type=\"module\">"]);
    const opened = debug.lastIndexOf("<script type=\"module\">");
    const reader = withoutComments(debug.slice(opened + "<script type=\"module\">".length, debug.indexOf("</script>", opened)));
    assert.deepEqual([...reader.matchAll(/\bT\s*\.\s*([\w$]+)/g)].map((m) => m[1]), ["events", "identity", "distro", "ready"], "debug.html reads the harness");
    assert.deepEqual([count(reader, /\bT\b/g), count(reader, /\bDebug\b/g), count(reader, /\bRetichatTest\b/g)], [6, 3, 3],
        "and holds it as T, which it shows the console as window.Debug, and nowhere else");
});

const quiet = { log() {}, warn() {}, error() {} };

/**
 * The device's rfed.link as _ensureRfedLink makes it: a real lib/reticulum
 * link (the endpoint's openLink) to an RFed node's rfed.link, two endpoints
 * joined in process (test_link_pair.mjs), so its coming-up, its STALE and its
 * recovery and its close are the Link's own. The hello (_sayHello) is
 * answered when the test says (`hellos`); the identify is the real one, which
 * the node hears (`identified`). What an accepted hello on a new link starts
 * (_onRfedLinkEstablished, whose run sends what is owed) and the flush
 * (_sendDistroOutbox) are recorded.
 */
async function makeRfedLink() {
    const clock = new VirtualClock(T0);
    // The node's packets are lost on the way until `silentUntil` (the pair's
    // clock): the client's link hears nothing from it then.
    let silentUntil = -Infinity;
    const pair = await rfedPair({ clock, drop: (raw, from) => from === "node" && clock.now() < silentUntil });
    const identified = [];
    pair.rfed.on("link", (link) => link.on("identified", (identity) => identified.push(identity.hashHex)));
    const hellos = [];
    const comingUps = [];
    const flushes = [];
    const id = await Identity.create();
    const self = {
        ...withoutBackup(),
        _endpoint: pair.client,
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedServiceReady: new Set(["link"]), _rfedLinkState: new Map(),
        _rfedReopenArmed: new Set(), _rfedHello: null, _rfedSubscriptionPromises: new Map(),
        _distroUploads: new DistroUploads({ log: { error() {}, warn() {} } }),
        _getRfedDest: () => pair.destination,
        _waitForRfedService: () => assert.fail("the node's announce was heard"),
        _sayHello: (link) => new Promise((answer) => hellos.push({ link, answer })),
        _onRfedLinkEstablished: (key, link) => { comingUps.push([key, link]); },
        _sendDistroOutbox: (link, trigger) => { flushes.push([trigger, link]); },
        _servePushes() {},
        _onRfedLinkClosed() {},
    };
    const env = {
        IdMgr: { id }, Rfed, LinkState, Date, console: quiet, rttMs: fn("rttMs", "link", {}),
        RFED_LINK_IDLE: constValue("RFED_LINK_IDLE"), RFED_LINK_ESTABLISHING: constValue("RFED_LINK_ESTABLISHING"),
        RFED_LINK_ESTABLISHED: constValue("RFED_LINK_ESTABLISHED"), RFED_LINK_FAILED: constValue("RFED_LINK_FAILED"),
        RFED_LINK_MAX_REQUEST_SIZE: 1_000_000, RFED_PERSISTENT_KEYS: constValue("RFED_PERSISTENT_KEYS"),
    };
    install(self, env, ["_ensureRfedLink()", "_rfedCarrier()"]);
    /** A new rfed.link is made and comes up; the node answers its hello with `hello` (null: not yet). */
    const open = async (hello = { ok: true }) => {
        const opening = self._ensureRfedLink();
        opening.catch(() => {});
        const link = pair.opened.at(-1);
        await until(pair, () => hellos.some((h) => h.link === link), "the hello said on the new link");
        if (hello) {
            hellos.find((h) => h.link === link).answer(hello);
            await until(pair, () => (hello.ok ? self._rfedCarrier() === link : link.state === LinkState.CLOSED), "the hello's answer taken");
        }
        return { link, opening };
    };
    /** `link` hears nothing from its node for its stale time (the node's
     *  answers to its keepalives are lost), so the real Link goes STALE; then
     *  the node's answer to the keepalive it sends as it goes stale comes
     *  through, and the Link is ACTIVE again and fires "active". */
    const recover = async (link) => {
        let stale = 0;
        const off = link.on("stale", () => { stale++; });
        silentUntil = clock.now() + link.staleTime - 1;
        for (let i = 0; i < 4 * link.staleTime && !(stale && link.state === LinkState.ACTIVE); i++) await pair.advance(1);
        off();
        assert.ok(stale > 0, "quiet for its stale time, the link went STALE");
        assert.equal(link.state, LinkState.ACTIVE, "and its node's answer to its keepalive took it back to ACTIVE");
    };
    return { pair, self, id, identified, hellos, comingUps, flushes, open, recover };
}

test("a recovery of an rfed.link that does not carry the outbox sends nothing: one whose hello the node has not accepted, or one the page has let go of", async () => {
    const c = await makeRfedLink();
    const { link: first } = await c.open(null);
    assert.equal(c.self._rfedCarrier(), null, "its hello is not answered: not up for anything");
    await c.recover(first);
    assert.deepEqual(c.flushes, [], "what is owed waits for an accepted hello");

    const d = await makeRfedLink();
    const { link } = await d.open();
    // disconnect() lets go of rfed.link before its close runs.
    d.self._rfedLinks.delete("link");
    await d.recover(link);
    assert.deepEqual(d.flushes, [], "a link the page let go of carries nothing");
});

test("what the distro is owed goes when a STALE rfed.link recovers", async () => {
    const c = await makeRfedLink();
    const { link } = await c.open();
    assert.ok(link instanceof Link, "the real Link class");
    assert.equal(c.self._rfedCarrier(), link, "its hello accepted: it carries the outbox");
    // Up, then quiet for its stale time: the Link marked it STALE. The node
    // answers a keepalive: the Link takes it straight back to ACTIVE with no
    // new hello, so no new link's work runs.
    await c.recover(link);
    assert.deepEqual(c.flushes, [["recovered", link]], "sent on the recovery, not left for a new link that may never come");
    assert.deepEqual(c.comingUps.length, 1, "and the hello's work ran once, for the new link alone");
});

test("rfed.link's 'up' identifies and says the hello; only a hello the node accepts runs the new link's work, once; a refused one runs nothing and closes the link; a recovery runs only the flush; making the link runs neither", async () => {
    // Review of 9d45faa (RW2): the new link's work runs the flush, so it runs
    // on the link's coming-up and nothing else. RFed version 3 (RFed.md
    // §3.1): the coming-up is the node's accepted hello, so nothing is sent
    // on a link before it.
    const c = await makeRfedLink();
    const opening = c.self._ensureRfedLink();
    const [link] = c.pair.opened;
    assert.deepEqual([c.flushes, c.comingUps, c.hellos.length], [[], [], 0], "nothing runs until the link comes up");
    await until(c.pair, () => c.hellos.length > 0 && c.identified.length > 0, "the link up, identified, and its hello said");
    await c.pair.settle();
    assert.deepEqual([c.identified, c.hellos.map((h) => h.link)], [[c.id.hashHex], [link]], "identify, then the hello, and nothing else");
    assert.deepEqual([c.flushes, c.comingUps, c.self._rfedCarrier()], [[], [], null], "nothing until the node answers");
    c.hellos[0].answer({ ok: true });
    assert.equal(await opening, link);
    assert.deepEqual([c.flushes, c.comingUps], [[], [["link", link]]], "the new link's work, once; its run sends what is owed (below)");
    await c.recover(link);
    assert.deepEqual([c.flushes, c.comingUps], [[["recovered", link]], [["link", link]]]);

    const refused = await makeRfedLink();
    const { link: closing, opening: refusedOpening } = await refused.open({ ok: false, kind: "refused", reason: "no_identity" });
    await assert.rejects(refusedOpening, /closed before the node accepted its hello/);
    assert.equal(closing.state, LinkState.CLOSED, "a refused hello closes the link (RFed.md §3.1 item 3)");
    assert.deepEqual([refused.flushes, refused.comingUps, refused.self._rfedCarrier()], [[], [], null], "and runs nothing");
});

test("an accepted hello on a new link runs the Distro's step and its queue, then sends what is owed (\"hello\"); a hello said again on a link that is up sends nothing; a run whose link went sends nothing on it", async () => {
    // James, 2026-11-05: "distro and propagation should be first" (iOS and
    // Android RfedHello): what is owed goes after the Distro's registration
    // and its queue, so a sibling's change is applied before this device's
    // own goes, and before any channel step.
    const D = Buffer.alloc(16, 0xdd);
    const order = [];
    const make = () => {
        const link = { state: LinkState.ACTIVE };
        const self = {
            ...withoutBackup(),
            _cfg: { rfedNodeHash: "ab".repeat(16) }, _rfedLinks: new Map([["link", link]]), _rfedReopenArmed: new Set(), _rfedLinkGeneration: 0,
            _rfedHello: null, _rfedForgetting: null, _rfedHelloRun: null, _rfedHelloParked: null, _rfedSubscriptionPromises: new Map(),
            _unregisterDistroAt: async () => order.push("unregister"),
            _distroAtHello: async () => order.push("the Distro"),
            _pullDistroMessages: async () => { order.push("the Distro's queue"); return []; },
            _sendDistroOutbox: async (on, trigger) => order.push(`owed (${trigger})${on === link ? "" : " on another link"}`),
            _rfedAsk: async (path) => { order.push(path); return { ok: true }; },
            _fetchPropagatedMessages: async () => order.push("LXMF"),
            _ensureChannelSubscribed: async () => order.push("subscribe"),
            _pullListedChannel: async () => order.push("pull"),
        };
        const env = {
            Rfed, LinkState, console: quiet,
            ChannelStore: { moveToNode: () => 0, getAll: () => [], getByHash: () => null },
            DistroManager: { has: true, lxmfDeliveryHash: D.toString("hex") },
        };
        install(self, env, ["_onRfedLinkEstablished(key, link, hello)", "_takeHello(link, hello, comingUp)", "async _runAfterHello(link, hello, comingUp)", "_rfedOwn()"]);
        return { self, link };
    };
    const settled = async (self) => { while (self._rfedHelloRun) await self._rfedHelloRun; };
    // The node lists this device's Distro, and two messages wait under it.
    const hello = Rfed.readHello([true, [], [[D, true]], [], [[D, 2]], 0, null]);
    assert.equal(hello.ok, true);

    const { self, link } = make();
    self._onRfedLinkEstablished("link", link, hello);
    await settled(self);
    assert.deepEqual(order, ["the Distro", "the Distro's queue", "owed (hello)"], "the Distro's step, its queue, then what is owed, on this link");

    order.length = 0;
    self._takeHello(link, hello, false);
    await settled(self);
    assert.deepEqual(order, ["the Distro", "the Distro's queue"], "a hello said again (_rfedHelloAgain) is no coming-up: nothing owed goes");

    order.length = 0;
    const gone = make();
    gone.self._distroAtHello = async () => { order.push("the Distro"); gone.link.state = LinkState.CLOSED; };
    gone.self._onRfedLinkEstablished("link", gone.link, hello);
    await settled(gone.self);
    assert.deepEqual(order, ["the Distro"], "the link went during the Distro's step: its run ends, and what is owed waits for the next link");
});

test("rfed.link's close decides the Distro Syncs sent on it lost, and only those; a superseded link's too", async () => {
    // Review of 9f058e9 (2026-10-03), of the propagation link that carried
    // these then: no proof can come over a closed link, and nothing decided
    // such an upload, so its §1 watch fired 5 s later saying the proof or the
    // exchange would decide it. RFed version 3: no answer to /distro/sync can
    // come over a closed rfed.link. The close here is the node's own, heard
    // by the device's Link ("closed").
    const outcome = (u) => u.outcome.then(() => "proved", (e) => `lost: ${e.message}`);
    const c = await makeRfedLink();
    const { link } = await c.open();
    const onIt = c.self._distroUploads.track("the join of #x (§17.12)", link);
    const elsewhere = c.self._distroUploads.track("the sent-copy for 01234567 (§17.11)", { other: true });
    c.self._distroUploads.left(onIt);
    await c.pair.links[0].close();
    await until(c.pair, () => link.state === LinkState.CLOSED, "the device's end closed by the node's close");
    assert.equal(onIt.settled, "lost", "decided by the close itself, never left to wait");
    assert.equal(await outcome(onIt), "lost: rfed.link closed before the node answered it");
    assert.equal(onIt.watch, null, "its §1 watch stopped");
    assert.equal(elsewhere.settled, null, "an upload on another link is not this close's");
    assert.equal(c.self._rfedLinks.has("link"), false, "the page lets go of the link that closed");

    // A link the page no longer holds as its rfed.link closes later, superseded.
    const s2 = await makeRfedLink();
    const { link: old } = await s2.open();
    const upload = s2.self._distroUploads.track("the leave of #y (§17.12)", old);
    const newer = { state: LinkState.ACTIVE };
    s2.self._rfedLinks.set("link", newer);
    await s2.pair.links[0].close();
    await until(s2.pair, () => old.state === LinkState.CLOSED, "the old link closed by the node's close");
    assert.equal(upload.settled, "lost", "decided by the close itself");
    assert.equal(await outcome(upload), "lost: rfed.link closed before the node answered it");
    assert.equal(s2.self._rfedLinks.get("link"), newer, "and leaves the link that replaced it alone");
});

test("at most one Distro Sync of an entry is in flight: a newer rfed.link that replaced a STALE one decides nothing and sends nothing again while the old one's is open; the old link's close decides it, and it goes once at the next coming-up, never at once", async () => {
    // DESIGN_PRINCIPLES §3, what a device owes its distro: a STALE link
    // replaced by a new one decides nothing, and the old link keeps its
    // grace for a late answer (James, 2026-10-03). Its own close then
    // decides the entry not proved, and it waits for the next coming-up,
    // never sent on the failure alone. rfed.link is never replaced while it
    // is open, so the page has no send on the newer link at that close (the
    // third ruling's, James, 2026-10-03). The close is the one
    // _ensureRfedLink's "closed" listener makes (the test above runs it), and
    // so is its reason.
    const distro = await Identity.create();
    const send = await makeSend({ distro, deviceHash: OTHER_DEVICE, answers: "manual" });
    await send.run(R, "on a link that went STALE");
    const old = send.link;
    assert.equal(send.sent.length, 1);
    const newer = rfedLink(send.sent, { answers: "manual" });
    await send.up(newer);
    assert.equal(send.sent.length, 1, "the newer link's coming-up leaves it to the open one: no second Distro Sync, one stamp, one fan-out");
    assert.deepEqual(send.events, [], "and decides nothing");
    send.self._distroUploads.cut("rfed.link closed before the node answered it", old);
    await send.until(() => send.events.length === 1, "the old link's loss said");
    assert.equal(send.sent.length, 1, "the old link's close: nothing goes at once");
    assert.deepEqual(send.events.map((e) => [e.kind, e.detail.message]), [["error", "rfed.link closed before the node answered it"]], "the old one's loss, said");
    await send.up(newer);
    assert.equal(send.sent.length, 2, "the next coming-up: it goes once");
    assert.equal(send.sent[1].link, newer, "on the newer link");
    assert.equal(send.answer([true], send.sent[1]), true);
    await send.until(() => send.owed().length === 0, "proved: owed no more");
    assert.deepEqual(send.owed(), []);
    await send.up(newer);
    assert.equal(send.sent.length, 2, "proved: nothing more goes");
});

test("no copy without a distro, or to the distro itself", async () => {
    const none = await makeSend({ distro: null, deviceHash: OTHER_DEVICE });
    await none.run(R, "x");
    assert.equal(none.sent.length, 0);
    assert.deepEqual(none.owed(), []);
    const distro = await Identity.create();
    const self = await makeSend({ distro, deviceHash: OTHER_DEVICE });
    await self.run(lxmfHash(distro), "x");
    assert.equal(self.sent.length, 0);
    assert.deepEqual(self.owed(), []);
});

// ── receive ─────────────────────────────────────────────────────────────────

/**
 * A blob as the distro's node hands it over: D, then an LXMF message to D
 * packed and signed by `signer` (lib/lxmf packMessage), its source
 * `sourceHash` (the signer's own lxmf.delivery address unless given),
 * encrypted to D. Its LXMF timestamp is `timestampMs`, so a test can tell
 * the copy's own timestamp from the moment it arrived, and knows the src:ts
 * key the receiver dedupes on.
 */
async function blobFor(distro, { signer = distro, sourceHash = null, fields, content = "hi there", timestampMs = Date.now() }) {
    const D = fromHex(lxmfHash(distro));
    const message = await packMessage({
        source: signer, destinationHash: D, sourceHash: sourceHash ?? fromHex(lxmfHash(signer)),
        timestamp: timestampMs / 1000, title: "", content, fields,
    });
    return Buffer.concat([D, await distro.encrypt(message.packed.subarray(16))]);
}

/**
 * The receiver of a blob for the distro, as the page runs it: the shipped
 * _handleDistroBlob (the queue) and _handleDistroBlobNow, with the record
 * the page makes of the message (_recordOfRead, lib/retichat_message.js
 * receivedRecord; the source's key, _identityFor: none is held here), over
 * stores that record what is kept. The handler runs to
 * its end on every blob: it fails the test, rather than reading as a drop,
 * when it throws (its catch logs "Failed to handle blob").
 */
function makeReceiver(distro, deviceHash) {
    const stored = [];
    const contacts = new Set();
    const seen = new Set();
    const MsgStore = { add: (hash, m) => { const s = { id: String(stored.length), timestamp: -1, ...m }; stored.push({ hash, msg: s }); return s; } };
    // The rows the receiver keeps: keep() only, a hidden row (James,
    // 2026-10-02: a distro message makes no contact); no add() to call.
    const ContactStore = { get: () => null, keep: (h) => contacts.add(h), touch() {}, acceptMessageName() { return false; } };
    const DistroSeen = { check: (k) => { if (seen.has(k)) return true; seen.add(k); return false; }, forget: (k) => seen.delete(k) };
    const harness = [];
    const Harness = { event: (name, data) => harness.push({ name, data }), error() {} };
    const DistroManager = { identity: distro, lxmfDeliveryHash: lxmfHash(distro) };
    const events = [];
    const siblings = [];
    const warnings = [];
    const failures = [];
    const console = { log() {}, warn: (...a) => warnings.push(a.join(" ")), error: (...a) => failures.push(a.map(String).join(" ")) };
    const self = {
        ownHash: deviceHash,
        _endpoint: null,
        _distroBlobs: Promise.resolve(),
        _pendingTickets: new Map(),
        _onMsg: [(m, peer) => events.push({ m, peer })],
        // A copy's 0xFD is a device of D (GROUPS-DISTRO-DESIGN.md §9.1).
        _learnDistroSibling: (d, by) => siblings.push(by),
    };
    install(self, {
        DistroManager, Buffer, DistroSeen, Harness, ContactStore, MsgStore, console,
        readMessage, validityOf, Validity, receivedRecord, refuseAsPython, isRefusal, PayloadRefused,
        readChannelSync, readGroupSync, groupEntriesOfPayload, distroSentCopyFromFields, distroControlType, sentHashFromFields,
        isDeliveryNotification, notificationTicketOf, DISTRO_ATTACHMENT_PLACEHOLDER: constValue("DISTRO_ATTACHMENT_PLACEHOLDER"),
        toHex, fromHex, sentTimeMs, ownLxmfDestinationHash: () => deviceHash, Identity, addressHexOf, Field,
    }, ["_handleDistroBlob(distroHash, blob)", "async _handleDistroBlobNow(distroHash, blob)", "async _recordOfRead(message, method)",
        "_recordOf(event)", "async _identityFor(sourceHex)", "_knownIdentity(sourceHex)"]);
    const run = async (blob) => {
        const kept = await self._handleDistroBlob(null, blob);
        assert.deepEqual(failures, [], "the handler ran to its end");
        return kept;
    };
    return { run, stored, contacts, events, seen, harness, siblings, warnings };
}

const marker = (to, by) => new Map([[0xFB, "rfed.distro.sent"], [0xFC, to], [0xFD, by]]);
const ME = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

test("another device's copy is stored as OUTGOING in the conversation with R", async () => {
    const distro = await Identity.create();
    const D = lxmfHash(distro);
    const rx = makeReceiver(distro, ME);
    // Sent an hour before it arrives here (a laptop that was asleep): the
    // bubble must sit where the message was sent, not where it was synced.
    const sentAtMs = Date.now() - 3_600_000;
    const blob = await blobFor(distro, { fields: marker(R, OTHER_DEVICE), content: "sent on the phone", timestampMs: sentAtMs });
    assert.equal(await rx.run(blob), true);
    assert.equal(rx.stored.length, 1);
    const { hash, msg } = rx.stored[0];
    assert.equal(hash, R, "the conversation with the recipient, not with D");
    assert.equal(msg.dir, "out");
    assert.equal(msg.status, "sent", "never delivered/proved");
    assert.equal(msg.srcHash, D, "from the distro, i.e. me");
    assert.equal(msg.via, "distro");
    assert.equal(msg.content, "sent on the phone");
    assert.equal(msg.timestamp, sentAtMs, "the copy's LXMF timestamp in ms, not its arrival time");
    assert.ok(rx.contacts.has(R), "the recipient's row kept (hidden: no contact), so the conversation shows by its messages");
    assert.equal(rx.events.length, 1);
    assert.equal(rx.events[0].peer, R);

    assert.equal(await rx.run(blob), true, "stream + pull of the same copy");
    assert.equal(rx.stored.length, 1, "stored once");
});

test("this device's own echo is dropped (and deduped)", async () => {
    const distro = await Identity.create();
    const D = lxmfHash(distro);
    const rx = makeReceiver(distro, ME);
    const sentAtMs = Date.now() - 60_000;
    const echo = await blobFor(distro, { fields: marker(R, ME), timestampMs: sentAtMs });
    assert.equal(await rx.run(echo), true);
    assert.equal(rx.stored.length, 0);
    assert.equal(rx.events.length, 0);
    // Recorded as seen BEFORE the 0xFD drop, under the same src:ts key as
    // every fan-out message, so a re-delivery (stream + PULL) stops at the
    // dedupe instead of being re-parsed as a fresh copy (§17.11).
    const key = `${D}:${sentAtMs / 1000}`;
    assert.deepEqual([...rx.seen], [key], "the echo's src:ts key is recorded");
    assert.equal(await rx.run(echo), true, "re-delivery of the echo");
    assert.equal(rx.stored.length, 0);
    assert.deepEqual(rx.harness.map((e) => e.name), ["distro-dup"], "the repeat is caught as a duplicate");
});

// A copy whose payload carries a fifth element (an LXMF stamp). LXMF signs the
// four-element payload and appends the stamp afterwards, so the signature is
// over [timestamp, title, content, fields] only.
async function stampedBlobFor(distro, { fields, content, timestampMs }) {
    const D = Buffer.from(lxmfHash(distro), "hex");
    const payload4 = [msgpack.float64(timestampMs / 1000), Buffer.from(""), Buffer.from(content), fields];
    const hashed = Buffer.concat([D, D, msgpack.encode(payload4)]);
    const signature = await distro.sign(Buffer.concat([hashed, sha256(hashed)]));
    const packed5 = msgpack.encode([...payload4, Buffer.alloc(32, 7)]);
    return Buffer.concat([D, await distro.encrypt(Buffer.concat([D, signature, packed5]))]);
}

test("a genuine copy that carries a stamp is stored (the stamp is not signed)", async () => {
    const distro = await Identity.create();
    const rx = makeReceiver(distro, ME);
    const sentAtMs = Date.now() - 5_000;
    assert.equal(await rx.run(await stampedBlobFor(distro, { fields: marker(R, OTHER_DEVICE), content: "stamped", timestampMs: sentAtMs })), true);
    assert.equal(rx.stored.length, 1, "a stamp must not make a genuine copy fail rule 2");
    assert.equal(rx.stored[0].msg.content, "stamped");
});

test("a forged copy is dropped at the signature rule even when it claims to be this device's echo", async () => {
    const distro = await Identity.create();
    const forger = await Identity.create();
    const rx = makeReceiver(distro, ME);
    // Claims source D (packed as D's address, signed with the forger's key) and 0xFD = this device.
    const D = fromHex(lxmfHash(distro));
    const forged = await blobFor(distro, { signer: forger, sourceHash: D, fields: marker(R, ME), content: "forged" });
    // false since 2026-09-30: nothing was kept, so rfed is not told the web
    // holds it (a push answers with this), and a later copy is judged again.
    assert.equal(await rx.run(forged), false);
    assert.equal(rx.stored.length, 0);
    assert.deepEqual([...rx.seen], [], "not recorded as seen");
    assert.ok(rx.warnings.some((w) => w.includes("fails the distro signature")), `rule 2 speaks before rule 3: ${rx.warnings}`);
});

test("a copy whose 0xFC is the distro itself is dropped (rule 4)", async () => {
    const distro = await Identity.create();
    const rx = makeReceiver(distro, ME);
    assert.equal(await rx.run(await blobFor(distro, { fields: marker(lxmfHash(distro), OTHER_DEVICE) })), false, "nothing kept");
    assert.equal(rx.stored.length, 0, "never opens a chat with the distro address");
});

test("a copy with a malformed 0xFC is dropped", async () => {
    const distro = await Identity.create();
    const rx = makeReceiver(distro, ME);
    assert.equal(await rx.run(await blobFor(distro, { fields: marker("not-a-hash", OTHER_DEVICE) })), false, "nothing kept");
    assert.equal(rx.stored.length, 0);
});

test("the marker from a source other than our distro is ignored", async () => {
    const distro = await Identity.create();
    const stranger = await Identity.create();
    const rx = makeReceiver(distro, ME);
    assert.equal(await rx.run(await blobFor(distro, { signer: stranger, fields: marker(R, OTHER_DEVICE) })), false, "nothing kept");
    assert.equal(rx.stored.length, 0);
});

test("a copy claiming source D without D's signature is dropped", async () => {
    const distro = await Identity.create();
    const forger = await Identity.create();
    const D = fromHex(lxmfHash(distro));
    const rx = makeReceiver(distro, ME);
    assert.equal(await rx.run(await blobFor(distro, { signer: forger, sourceHash: D, fields: marker(R, OTHER_DEVICE), content: "forged" })), false, "nothing kept");
    assert.equal(rx.stored.length, 0);
});

test("a fan-out message without the marker keeps today's behaviour", async () => {
    const distro = await Identity.create();
    const sender = await Identity.create();
    const rx = makeReceiver(distro, ME);
    assert.equal(await rx.run(await blobFor(distro, { signer: sender, fields: new Map(), content: "hello D" })), true);
    assert.equal(rx.stored.length, 1);
    assert.equal(rx.stored[0].hash, lxmfHash(sender));
    assert.equal(rx.stored[0].msg.dir, "in");
    assert.equal(rx.stored[0].msg.status, "delivered");
});

// ── the custom triple as distro.rs reads it: integer keys, str or bin ──────

test("distroSentCopyFromFields reads 0xFB-0xFD only from a msgpack str or bin, found by integer value: an array holding the marker is no marker, one holding a hash no recipient and no sender", () => {
    assert.equal(distroSentCopyFromFields(new Map([[0xFB, ["rfed.distro.sent"]], [0xFC, R], [0xFD, OTHER_DEVICE]])), null, "0xFB an array");
    assert.equal(distroSentCopyFromFields(new Map([[0xFB, 7], [0xFC, R]])), null, "0xFB an int");
    for (const bad of [[R], 5, 1.5, true, new Map([[0, R]])]) {
        assert.deepEqual(distroSentCopyFromFields(new Map([[0xFB, "rfed.distro.sent"], [0xFC, bad], [0xFD, OTHER_DEVICE]])),
            { toHex: null, byHex: OTHER_DEVICE }, `0xFC = ${String(bad)}: a malformed copy`);
    }
    for (const bad of [[OTHER_DEVICE], 5, true]) {
        assert.deepEqual(distroSentCopyFromFields(new Map([[0xFB, "rfed.distro.sent"], [0xFC, R], [0xFD, bad]])),
            { toHex: R, byHex: "" }, `0xFD = ${String(bad)}: no sender`);
    }
    assert.deepEqual(distroSentCopyFromFields(new Map([[251n, "rfed.distro.sent"], [252n, R], [253n, OTHER_DEVICE]])),
        { toHex: R, byHex: OTHER_DEVICE }, "uint 64 keys (BigInt), as rmpv's as_u64 reads them");
});

/** A blob from D whose fields map is `fieldsHex` byte for byte (a float or
 *  uint 64 key, an array in 0xFC: no Map packs these), signed by D. */
async function rawBlobFor(distro, fieldsHex, { content = "sent on the phone", timestampMs = Date.now() } = {}) {
    const D = Buffer.from(lxmfHash(distro), "hex");
    const head = Buffer.from(msgpack.encode([msgpack.float64(timestampMs / 1000), new Uint8Array(0), Buffer.from(content)]));
    assert.equal(head[0], 0x93);
    const payload = Buffer.concat([Buffer.from([0x94]), head.subarray(1), Buffer.from(fieldsHex, "hex")]);
    const hashed = Buffer.concat([D, D, payload]);
    const signature = await distro.sign(Buffer.concat([hashed, sha256(hashed)]));
    return Buffer.concat([D, await distro.encrypt(Buffer.concat([D, signature, payload]))]);
}

test("the distro path reads a sent copy from the payload's bytes as distro.rs sent_marker_from_fields reads it for the phones: integer keys only (a float 251.0 is no 0xFB, a uint 64 251 is), a str or bin each (an array [R] in 0xFC is no recipient, an array [me] in 0xFD not this device)", async () => {
    const distro = await Identity.create();
    const ascii = (s) => Buffer.from(s, "ascii").toString("hex");
    const str = (s) => (s.length < 32 ? (0xa0 | s.length).toString(16) : "d9" + s.length.toString(16).padStart(2, "0")) + ascii(s);
    const f64 = (x) => { const b = Buffer.alloc(9); b[0] = 0xcb; b.writeDoubleBE(x, 1); return b.toString("hex"); };
    const u64 = (n) => "cf" + n.toString(16).padStart(16, "0");
    const SENT = str("rfed.distro.sent"), FB = "ccfb", FC = "ccfc", FD = "ccfd";
    const outTo = (rx) => rx.stored.filter((s) => s.msg.dir === "out").map((s) => s.hash);
    // [what, fields map, stored as this user's message to R?]
    const cases = [
        ["control", "83" + FB + SENT + FC + str(R) + FD + str(OTHER_DEVICE), [R]],
        ["0xFC = [R]: a malformed copy, dropped (rule 4)", "83" + FB + SENT + FC + "91" + str(R) + FD + str(OTHER_DEVICE), []],
        ["0xFD = [me]: not this device's echo", "83" + FB + SENT + FC + str(R) + FD + "91" + str(ME), [R]],
        ["0xFB = [marker]: no copy", "83" + FB + "91" + SENT + FC + str(R) + FD + str(OTHER_DEVICE), []],
        ["float 64 251.0 for 0xFB: no copy", "83" + f64(251) + SENT + FC + str(R) + FD + str(OTHER_DEVICE), []],
        ["float 64 252.0 for 0xFC: no recipient", "83" + FB + SENT + f64(252) + str(R) + FD + str(OTHER_DEVICE), []],
        ["uint 64 251 for 0xFB: a copy", "83" + u64(0xfb) + SENT + FC + str(R) + FD + str(OTHER_DEVICE), [R]],
    ];
    const got = [];
    for (const [what, fieldsHex] of cases) {
        const rx = makeReceiver(distro, ME);
        await rx.run(await rawBlobFor(distro, fieldsHex));
        got.push([what, outTo(rx)]);
    }
    assert.deepEqual(got, cases.map(([what, , want]) => [what, want]));
});
