/**
 * WHICH MESSAGES THE WEB SENDS CARRY ITS TICKET (field 0x0C).
 *
 * The web client's delivery-notification ticket (lib/lxmf
 * newNotificationTicket: 16 hex characters in 0x0C, LXMF_BEHAVIOUR.md §9)
 * goes only into a direct message, on each of its three paths: the direct
 * send (_sendPacket), the propagated copy (_propagateMessage), and the
 * packing a Distro's sent copy names by its hash (_sentHashFor), all through
 * _packDM. Nothing else the web sends carries one: the phones take any
 * message with 0x0C, no content and no attachment for a delivery
 * notification and drop it, so a reaction, or any other field-only message,
 * with a ticket would be lost there (a reaction to a Distro among them).
 * Checked through the app's real methods, each message read back from the
 * bytes it was handed to lib/lxmf (or owed to the Distro) as:
 *   - a reaction (sendReaction) and its Distro sent copy;
 *   - the Group envelopes: invite, accept, the creator's status, a post, a
 *     reaction to it (sendGroupReaction), a leave;
 *   - a Distro sent copy of a direct message (_sendDistroSentCopy);
 *   - the identity transfer (RnsClient.sendDistroIdentity, from
 *     App._sendDistroViaLxmf);
 *   - the Channel and Group syncs, whose 0x0C is RFed SPEC §17.12 and
 *     §17.14's empty bin (lib/channel_sync.js, lib/group_sync.js: no ticket,
 *     so that a client older than those sections drops them), never a ticket.
 *
 * The clients are test_group_net.mjs's (the shipped code over lib/lxmf's
 * client, its sends recorded at the edge), with the direct message's and the
 * reaction's methods compiled onto them from app.js.
 *
 * Run: node --test sent_tickets.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Field, readMessage, notificationTicketOf } from "./lib/lxmf/index.js";
import { extractGroupFields } from "./lib/message_fields.js";
import { SendTransfers } from "./lib/send_progress.js";
import { appImports, constValue, installMethods, WAIT_BOUND_MS, failOnSilentThrows } from "./test_app_source.mjs";
import { groupClient, network, settle, lxmfHash, hex, quiet, Identity } from "./test_group_net.mjs";

failOnSilentThrows();

const IMPORTS = await appImports();

/** The fields of a full packing, as its recipient reads them (lib/lxmf). */
const fieldsOf = async (packed) => (await readMessage(Uint8Array.from(packed))).fields;
/** The web client's ticket a packing's fields carry, or null (lib/lxmf notificationTicketOf). */
const webTicket = (fields) => notificationTicketOf(fields);

/** Waits until `check()` holds, the network settled (its own promises) between each look. The bound is real
 *  time (WAIT_BOUND_MS), a failure bound only. */
async function until(check, what) {
    for (const started = Date.now(); Date.now() - started < WAIT_BOUND_MS;) {
        await settle();
        if (check()) return;
        await new Promise((r) => setImmediate(r));
    }
    assert.fail(`never within ${WAIT_BOUND_MS / 1000} s (real time): ${what}`);
}

/** Every pair reaches each other and holds the other's key. */
async function acquaint(all, extra = []) {
    for (const x of all) {
        for (const y of all) if (x !== y) x.reachable(y.own).know(y);
        for (const h of extra) x.reachable(h);
    }
    await settle();
}

/** The reaction's methods (sendReaction, sendGroupReaction and what they
 *  call) and the direct message's sends, compiled from app.js onto `u.self`. */
function sends(u) {
    const env = {
        ...IMPORTS, MsgStore: u.MsgStore, GroupMsgStore: u.GroupMsgStore, GroupStore: u.GroupStore, ContactStore: u.ContactStore,
        Harness: u.Harness, console: quiet, Date, IdMgr: { has: true, id: u.me, pubKey: u.pubKey }, DistroManager: u.DistroManager,
        NameLedgerStore: u.NameLedgerStore, OwnNames: { message: u.name },
        // The propagation delay and the send ceiling are timers of the page: none fires here.
        setTimeout: () => 0, clearTimeout() {},
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
    };
    Object.assign(u.self, {
        _pendingTimeouts: new Map(), _propagationCopies: new Map(), _sendTransfers: new SendTransfers(), _onSendProgress: [],
        _cfg: { propagationNodeHash: "b".repeat(32) },
        // Text only: no attachment's bytes to read.
        _attachmentFieldNow: () => null, _attachmentField: async () => null,
    });
    installMethods(u.self, env, [
        "async sendReaction(contact, record, emoji)", "_dispatchReaction(contact, message)",
        "_followStamp(outgoing, contactHash, messageId)",
        "async sendGroupReaction(groupId, record, emoji)", "_applyReaction(store, convHash, record, reactor, emoji, at)",
        "_takeReaction(reaction, chat)",
        "async _dispatchMessage(contact, outMsg)",
        "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "async _propagateMessage(contact, outMsg)", "async _sentHashFor(contact, outMsg)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_followTransfer(outgoing, convHash, msgId, leg)", "_recordNameDelivered(contactHash, msgId)",
        "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
        "async _sendDistroSentCopy(recipientHex, title, content, sent = null)",
        "_sendDistroChannelSync(op, ch, atMs)",
    ]);
    return u;
}

/** What `u` has handed lib/lxmf since `from`, each read back: { to, via, fields }. */
const handed = async (u, from = 0) => Promise.all(u.sent.slice(from).map(async (s) => ({ to: s.to, via: s.via, fields: await fieldsOf(s.bytes) })));
/** What `u` has owed its Distro since `from`, each read back: { kind, op, fields }. */
const owed = async (u, from = 0) => Promise.all(u.owed.slice(from).map(async (e) => ({ kind: e.kind, op: e.op ?? null, fields: await fieldsOf(Buffer.from(e.packed, "base64")) })));

test("these tests read the ticket where the web writes it: only _packDM puts a 0x0C into what app.js packs, and only the direct message's three paths make a ticket", async () => {
    const { app } = await import("./test_app_source.mjs");
    /** The RnsClient or App method of app.js around source index `at`. */
    const methodAt = (at) => [...app.slice(0, at).matchAll(/\n    (?:async )?([_A-Za-z$][\w$]*)\([^\n]*\) \{/g)].at(-1)?.[1];
    const writes = [...app.matchAll(/\[Field\.TICKET,|\.set\(Field\.TICKET/g)].map((m) => methodAt(m.index));
    assert.deepEqual(writes, ["_packDM"], "0x0C is written into a message's fields in _packDM alone");
    assert.match(app, /async _packDM\(contactHash, sender, \{ content, timestamp, ticket, name = null, attachments = null \}\) \{\s*const fields = new Map\(\[\[Field\.TICKET, ticket\]\]\);/);
    const made = [...app.matchAll(/newNotificationTicket\(\)/g)].map((m) => methodAt(m.index)).sort();
    assert.deepEqual(made, ["_propagateMessage", "_sendPacket", "_sentHashFor"], "a ticket is made for a direct message's three paths only");
    assert.doesNotMatch(app, /\.compose\(/, "nothing packs through lib/lxmf's compose, which adds a ticket by default");
});

test("a direct message carries the web client's ticket on each of its three paths: the direct send, the propagated copy, and the packing its Distro sent copy names", async () => {
    // A device: the direct send and the propagated copy.
    const u = sends(await groupClient({ name: "You" }));
    const peer = await Identity.create();
    const P = lxmfHash(peer);
    u.know(peer);
    await settle();
    const contact = { destHash: P, publicKey: hex(peer.publicKey), isDistro: false };
    const record = u.MsgStore.add(P, { dir: "out", content: "hello", status: "queued", srcHash: u.own, destHash: P });
    await u.self._dispatchMessage(contact, record);
    await until(() => u.sent.length === 1, "the direct send");
    const [direct] = await handed(u);
    assert.equal(direct.via, "packet", "the direct send");
    assert.match(webTicket(direct.fields) ?? "", /^[0-9a-f]{16}$/, "the direct send carries the web's ticket");
    await u.self._propagateMessage(contact, u.MsgStore.get(P).find((m) => m.id === record.id));
    const [copy] = await handed(u, 1);
    assert.equal(copy.via, "propagation", "the propagated copy");
    assert.match(webTicket(copy.fields) ?? "", /^[0-9a-f]{16}$/, "the propagated copy carries the web's ticket");

    // A device holding a Distro sends as the Distro: _sentHashFor packs the
    // message first, as its propagated copy will be, so the sent copy can
    // name its hash; the copy is then that same packing, ticket and all.
    const Did = await Identity.create();
    const d = sends(await groupClient({ name: "You", distro: Did }));
    d.know(peer);
    await settle();
    const r2 = d.MsgStore.add(P, { dir: "out", content: "from the distro", status: "queued", srcHash: lxmfHash(Did), destHash: P });
    await d.self._dispatchMessage(contact, r2);
    await until(() => d.owed.some((e) => e.kind === "sent"), "the sent copy owed to the Distro");
    const kept = d.MsgStore.get(P).find((m) => m.id === r2.id);
    assert.match(kept.lxmfTicket ?? "", /^[0-9a-f]{16}$/, "_sentHashFor packed it with the web's ticket");
    assert.match(kept.lxmfHash ?? "", /^[0-9a-f]{64}$/);
    await d.self._propagateMessage(contact, kept);
    const copies = (await handed(d)).filter((s) => s.via === "propagation");
    assert.equal(copies.length, 1);
    assert.equal(webTicket(copies[0].fields), kept.lxmfTicket, "the propagated copy is the packing _sentHashFor named: the same ticket");
    assert.equal((await readMessage(Uint8Array.from(d.sent.find((s) => s.via === "propagation").bytes))).hashHex, kept.lxmfHash, "and the same hash");
    const directs = (await handed(d)).filter((s) => s.via !== "propagation");
    assert.match(webTicket(directs[0].fields) ?? "", /^[0-9a-f]{16}$/, "the Distro's direct send carries one too");

    // The sent copy itself (the Distro's own field-only message) carries none.
    const [sentCopy] = (await owed(d)).filter((e) => e.kind === "sent");
    assert.equal(sentCopy.fields.has(Field.TICKET), false, "the Distro sent copy of a direct message carries no 0x0C");
});

test("a reaction carries 0x40 alone, no ticket; the Distro sent copy of one carries none either", async () => {
    for (const distro of [null, await Identity.create()]) {
        const u = sends(await groupClient({ name: "You", distro }));
        const peer = await Identity.create();
        const P = lxmfHash(peer);
        u.know(peer);
        await settle();
        const contact = { destHash: P, publicKey: hex(peer.publicKey), isDistro: false };
        const held = u.MsgStore.add(P, { dir: "in", content: "react to me", status: "delivered", srcHash: P, lxmfHash: "ab".repeat(32), timestamp: Date.now() });
        await u.self.sendReaction(contact, held, "👍");
        const [reaction] = await handed(u);
        const as = distro ? "as the Distro" : "as the device";
        assert.deepEqual([...reaction.fields.keys()], [Field.REACTION], `${as}: field 0x40 alone`);
        assert.equal(reaction.fields.has(Field.TICKET), false, `${as}: no ticket`);
        const readBack = await readMessage(Uint8Array.from(u.sent[0].bytes));
        assert.deepEqual([readBack.content.length, readBack.title.length], [0, 0], `${as}: a field-only message`);
        if (distro) {
            await until(() => u.owed.some((e) => e.kind === "sent"), "the reaction's sent copy");
            const [copy] = (await owed(u)).filter((e) => e.kind === "sent");
            assert.equal(copy.fields.has(Field.REACTION), true, "the sent copy carries the reaction");
            assert.equal(copy.fields.has(Field.TICKET), false, "and no ticket");
        }
    }
});

test("the Group envelopes carry no ticket: the invite, the accept, the creator's status, a post, a reaction to it, a leave", async () => {
    const c = sends(await groupClient({ name: "Cee" }));
    const m = sends(await groupClient({ name: "Emm" }));
    await acquaint([c, m]);
    const net = network(c, m);
    const { group } = c.self.createGroup("G", [m.own]);
    const id = group.groupId;
    await net.run();
    await m.page._acceptGroupInvite(id);
    await net.run();
    void c.self.sendGroupStatus(id, m.own);
    await net.run();
    void c.self.sendGroupMessage(id, "a post");
    await net.run();
    const post = m.GroupMsgStore.get(id).find((r) => r.content === "a post");
    assert.ok(post?.postId, "(fixture) the post arrived with its id");
    const reacting = m.self.sendGroupReaction(id, post, "👍");
    await net.run();
    await reacting;
    m.page._leaveGroup(id);
    await net.run();

    const envelopes = [...await handed(c), ...await handed(m)].map(({ fields }) => ({
        kind: fields.has(Field.REACTION) ? "reaction" : (extractGroupFields(fields)?.groupAction ?? "post"),
        fields,
    }));
    assert.deepEqual([...new Set(envelopes.map((e) => e.kind))].sort(), ["accept", "invite", "leave", "post", "reaction", "status"], "(fixture) every kind went");
    for (const { kind, fields } of envelopes) assert.equal(fields.has(Field.TICKET), false, `a group ${kind} carries no 0x0C`);
});

test("the Distro's field-only messages carry no ticket: the identity transfer; the Channel and Group syncs carry only the empty 0x0C of RFed SPEC §17.12 and §17.14", async () => {
    // The identity transfer, from a device to another of the user's: the
    // page's action (App._sendDistroViaLxmf), which the session builds and
    // sends (RnsClient.sendDistroIdentity; in a tab that is a window onto the
    // session's shared worker, the same call made there, LXMF_BEHAVIOUR.md
    // §11.1).
    const u = sends(await groupClient({ name: "You" }));
    const other = await Identity.create();
    const O = lxmfHash(other);
    u.know(other);
    await settle();
    const alerts = [];
    const distroManager = { has: true, exportHex: () => "11".repeat(64) };
    installMethods(u.self, {
        ...IMPORTS, ContactStore: u.ContactStore, DistroManager: distroManager, IdMgr: { id: u.me }, console: quiet, Date,
    }, ["async sendDistroIdentity(destHash)"]);
    const page = installMethods({}, {
        ...IMPORTS, document: { getElementById: (id) => (id === "distro-lxmf-dest" ? { value: O } : null) },
        ContactStore: u.ContactStore, DistroManager: distroManager, RnsClient: u.self,
        IdMgr: { id: u.me }, alert: (text) => alerts.push(text), console: quiet,
    }, ["async _sendDistroViaLxmf()"]);
    await page._sendDistroViaLxmf();
    assert.deepEqual(alerts, ["Distro identity sent! The recipient will be prompted to import it."]);
    const [transfer] = await handed(u);
    assert.equal(transfer.fields.get(Field.CUSTOM_TYPE), "rfed.distro.transfer");
    assert.equal(transfer.fields.has(Field.TICKET), false, "the identity transfer carries no 0x0C");

    // The syncs, from a device of D in a D-group and in a channel.
    const Did = await Identity.create();
    const D = lxmfHash(Did);
    const d = sends(await groupClient({ distro: Did, name: "You" }));
    const c = sends(await groupClient({ name: "Cee" }));
    const m = sends(await groupClient({ name: "Emm" }));
    await acquaint([d, c, m], [D]);
    c.know(Did);
    m.know(Did);
    await settle();
    const net = network(d, c, m);
    const listed = [m.own, D];
    const id = c.GroupStore.create("G", listed).groupId;
    void c.self.sendGroupInvites(id, "G", listed);
    await net.run();
    await d.page._acceptGroupInvite(id);
    await net.run();
    void d.self.sendGroupMessage(id, "from the distro");
    await net.run();
    const post = d.GroupMsgStore.get(id).find((r) => r.content === "from the distro");
    const reacting = d.self.sendGroupReaction(id, post, "👍");
    await net.run();
    await reacting;
    d.page._leaveGroup(id);
    await net.run();
    d.self._sendDistroChannelSync("join", { channelName: "public.tea", channelHash: "c0ffee".padEnd(32, "0") }, Date.now());
    await until(() => d.owed.some((e) => e.kind === "channel"), "the channel join owed");

    const syncs = await owed(d);
    const kinds = syncs.map((e) => (e.kind === "group" ? `group ${e.op}` : e.kind));
    for (const kind of ["group accept", "group post", "group react", "group leave", "channel"]) assert.ok(kinds.includes(kind), `(fixture) a ${kind} sync was owed`);
    for (const { kind, op, fields } of syncs.filter((e) => e.kind !== "sent")) {
        const what = `the ${kind}${op ? ` ${op}` : ""} sync`;
        assert.ok(fields.get(Field.TICKET) instanceof Uint8Array && fields.get(Field.TICKET).length === 0, `${what}: its 0x0C is the empty bin of §17.12/§17.14`);
        assert.equal(webTicket(fields), null, `${what}: no ticket`);
        assert.equal(fields.has(Field.REACTION), false, `${what}: a reaction rides in its 0xFC, never as 0x40`);
    }
    // And the group envelopes D's device sent carry none.
    for (const { fields } of await handed(d)) assert.equal(fields.has(Field.TICKET), false, "the D-group's envelopes carry no 0x0C");
});
