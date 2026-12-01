/**
 * UNCONFIRMED SENDS (LXMF_BEHAVIOUR.md §11.1, "Unconfirmed"; James,
 * 2026-11-30: "Mark it unconfirmed"), THROUGH THE APP'S OWN CODE.
 *
 * A session can stop with sends on their way: its worker closed (the last
 * tab, a reload, a newer version), or another tab took it over. The next
 * connection decides each send it did not make itself (connect():
 * _decideStoppedSends, over lib/unconfirmed.js, whose decisions
 * switch-tests/unconfirmed.test.js pins): one that had not gone out carries
 * on, as the same message; one that had gone out with no answer is
 * unconfirmed, and nothing sends it again but the user's Send again
 * (sendAgain). Here app.js's own code (compiled from its source,
 * test_app_source.mjs) runs on clients of test_group_net.mjs, lib/lxmf's
 * client behind each, every session over the storage the one before it
 * left (a reload):
 *   a. DMs. Gone out: unconfirmed, its delivery-notification ticket waited
 *      on again, so a notification that comes later proves it. Not gone out:
 *      carried on at the registration as the same message (its hash). No
 *      mark (kept by an earlier version): unconfirmed. This session's own,
 *      still on its way at a reconnect: untouched. Nothing of an unconfirmed
 *      DM goes by itself, however many connects.
 *   b. A Group post. The members its envelope had gone out to: unconfirmed.
 *      Those it had not gone to: sent at the registration, they alone. Send
 *      again: to the unconfirmed members alone, each the envelope it had
 *      (its hash). Its status follows its members'.
 *   c. A channel post, on a stand-in rfed.link. Gone out: unconfirmed, until
 *      the node's echo of it shows it sent and its kept bytes go. Not gone
 *      out: published at the registration. Send again: the very bytes it
 *      first went with.
 *   d. Send again refuses a send that is not unconfirmed, and any while the
 *      exchange is down: nothing goes, nothing changes.
 *   e. The bubble, in the real page in Chromium: an unconfirmed DM says so
 *      and offers Send again, which asks RnsClient.sendAgain for that chat
 *      and that message; the notification that comes later proves it, and
 *      the note and the button go. It runs only with RETICHAT_BOOT_TESTS=1
 *      (`npm run test:full`; deploy.sh always sets it).
 * That connect() decides first, in the tab that holds the lock, once, before
 * its config loads, is tab_lock.test.mjs's; that a takeover lets the
 * session's own sends go, exchange_truth.test.mjs's.
 *
 * Run: node --test unconfirmed_sends.test.mjs
 *      (the page: RETICHAT_BOOT_TESTS=1 node --test unconfirmed_sends.test.mjs)
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { toHex } from "./lib/reticulum/bytes.js";
import { Field, newNotificationTicket } from "./lib/lxmf/index.js";
import * as Rfed from "./lib/rfed.js";
import { channelHash, channelLxmUnpack } from "./lib/rfed_channel.js";
import { ChannelPublishes } from "./lib/channel_publish.js";
import { ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { SendTransfers } from "./lib/send_progress.js";
import { UNCONFIRMED, unconfirmedText } from "./lib/unconfirmed.js";
import { appImports, build, constValue, installMethods, memoryStorage, failOnSilentThrows } from "./test_app_source.mjs";
import { Identity, groupClient, lxm, lxmfHash, settle } from "./test_group_net.mjs";

failOnSilentThrows();

/** Every name app.js imports, as the page binds it: the ground of the environment the methods are compiled over. */
const IMPORTS = await appImports();
const quiet = { log() {}, warn() {}, error() {} };

/** The channel the posts here go to. */
const CH = "unconfirmed.posts";
const CHANNEL = { channelName: CH, channelHash: toHex(await channelHash(CH)), isSubscribed: true };

/**
 * rfed.link as a post's publish finds it (lib/reticulum's Link, as _requestKeptWhenLost uses it): each request
 * kept in `publishes` (its path, its bytes, and their [channel, post, stamp]), handed on at once ("delivered"), and
 * answered only when a test answers it (`answer(value)`): until then the node has not answered.
 */
function rfedLink() {
    const publishes = [];
    return {
        publishes,
        request(path, data) {
            const bytes = Buffer.from(data.bytes);
            const entry = { path, bytes, value: Rfed.decode(bytes) };
            const response = new Promise((resolve) => { entry.answer = (value) => resolve({ data: value }); });
            publishes.push(entry);
            return { response, sentAs: "packet", packetHash: null, once(event, fn) { if (event === "delivered") queueMicrotask(fn); } };
        },
    };
}

/** The channel's wire form of a publish, `channel | post`, as the node's echo carries it (RFed.md §4.3). */
const wireOf = (publish) => Buffer.concat([Buffer.from(publish.value[0]), Buffer.from(publish.value[1])]);

/**
 * Client `u` (test_group_net.mjs; what it hands lib/lxmf is `u.sent`) as a session runs its sends, app.js's own code
 * compiled onto it: a DM's send path (_dispatchMessage and what it calls), the registration's carry-on
 * (_dispatchQueued), the decision at connect (_decideStoppedSends), Send again (sendAgain), and a channel post's
 * publish on rfed.link (`link`) and the node's echo of one (_handleChannelPacket). A Group post's send path is u's
 * own. The channel's posts are kept in the real ChannelMsgStore over u's storage, so the session after finds them.
 * No page timer ever fires.
 */
function session(u, link = rfedLink()) {
    const ChannelMsgStore = build("ChannelMsgStore", { sGet: u.storage.sGet, sSet: u.storage.sSet, Date });
    const ChannelStore = {
        get: (name) => (name === CH ? CHANNEL : null), getByHash: (hash) => (hash === CHANNEL.channelHash ? CHANNEL : null),
        getAll: () => [CHANNEL], touch() {},
    };
    const names = { get: u.storage.sGet, set: u.storage.sSet };
    const env = {
        ...IMPORTS, MsgStore: u.MsgStore, GroupMsgStore: u.GroupMsgStore, GroupStore: u.GroupStore, ContactStore: u.ContactStore,
        ChannelStore, ChannelMsgStore, ChannelPostNamesStore: new ChannelPostNames(names), ChannelSenderNamesStore: new ChannelSenderNames(names),
        Harness: u.Harness, console: quiet, Date, IdMgr: { has: true, id: u.me, pubKey: u.pubKey, hash: u.me.hashHex },
        DistroManager: u.DistroManager, NameLedgerStore: u.NameLedgerStore, OwnNames: { message: u.name, channel: null },
        ownLxmfDestinationHash: () => u.own, setTimeout: () => 0, clearTimeout() {},
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
        Attachments: { warm: async () => [], cool() {} },
    };
    Object.assign(u.self, {
        _pendingTimeouts: new Map(), _propagationCopies: new Map(), _sendTransfers: new SendTransfers(), _onSendProgress: [],
        _cfg: { propagationNodeHash: "b".repeat(32) }, _attachmentFieldNow: () => null, _attachmentField: async () => null,
        _dmPacketLost() {},
        // rfed.link and what a post reads of the node: no stamp asked, no refusal.
        _rfedSendChain: Promise.resolve(), _lossWatch: new Map(), channelOnScreen: () => null,
        _channelPublishes: new ChannelPublishes({ setTimer: () => ({}), clearTimer() {}, log: quiet }),
        _ensureChannelSubscribed: async () => null, _rfedLinkFor: async () => link, _rfedPostCost: () => null,
        _heardOn() {}, _askRfedAnnounce() {}, _rfedRefusalClosesLink: () => false,
    });
    installMethods(u.self, env, [
        "async _dispatchMessage(contact, outMsg)", "_dispatchQueued()",
        "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "_followStamp(outgoing, contactHash, messageId)", "_followTransfer(outgoing, convHash, msgId, leg)",
        "async _propagateMessage(contact, outMsg)", "async _sentHashFor(contact, outMsg)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_recordNameDelivered(contactHash, msgId)", "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
        "_decideStoppedSends()", "async sendAgain(conversationHash, msgId)",
        "async sendChannelMessage(channelName, content)", "async _publishChannelPost(channelName, outMsg, poster, { again = false } = {})",
        "_setChannelPostStatus(channelName, msgId, status)", "async _handleChannelPacket(packetData)",
        "_requestKeptWhenLost(link, path, data, options, heardLost)",
    ]);
    return Object.assign(u, { ChannelMsgStore, link });
}

/** `check()`'s first truthy value, the clients settled between each look; a failure naming `what` after 10 s (a
 *  failure bound only, never a pass path: the condition is the event waited for). */
async function until(check, what) {
    for (const started = Date.now(); Date.now() - started < 10_000;) {
        await settle();
        const value = check();
        if (value) return value;
        await new Promise((resolve) => setImmediate(resolve));
    }
    assert.fail(`not within 10 s: ${what}`);
}

/** The fields `keys` of `record`. */
const pick = (record, keys) => Object.fromEntries(keys.map((key) => [key, record?.[key]]));

/** A DM from client `u` to `to`, stored and dispatched as sendMessage dispatches one once the exchange is up. */
function sendDm(u, to, content) {
    const record = u.MsgStore.add(to, { dir: "out", content, status: "queued", destHash: to });
    void u.self._dispatchMessage(u.ContactStore.get(to), record);
    return record;
}

test("a DM a stopped session left on its way, at the next connect: gone out, unconfirmed, its ticket waited on until a later delivery notification proves it; not gone out, carried on at the registration as the same message; no mark, unconfirmed; this session's own, untouched; nothing of an unconfirmed DM goes by itself", async () => {
    const storage = memoryStorage();
    const [me, peer] = await Promise.all([Identity.create(), Identity.create()]);
    const P = lxmfHash(peer);
    const dm = (u, id) => u.MsgStore.get(P).find((m) => m.id === id);

    // The session that stops, with three DMs on their way.
    const first = session(await groupClient({ me, storage, name: "You" }));
    first.know(peer);
    await settle();
    // Gone out: handed to the network (lib/lxmf's `going`), with no answer.
    const goneOut = sendDm(first, P, "gone out");
    await until(() => dm(first, goneOut.id)?.wentOut === true, "the first DM handed to the network");
    // Not gone out: its send never ready (its stamp still being made, say) when the session stopped.
    const handOn = first.self._lxmf.send;
    first.self._lxmf.send = (message, options) => Object.assign(handOn(message, options), { _ready() {} });
    const neverWent = sendDm(first, P, "never went");
    await until(() => dm(first, neverWent.id)?.lxmfHash, "the second DM packed");
    first.self._lxmf.send = handOn;
    const neverWentHash = dm(first, neverWent.id).lxmfHash;
    assert.deepEqual(pick(dm(first, neverWent.id), ["status", "wentOut"]), { status: "sending", wentOut: false }, "(fixture) on its way, not gone out");
    // Kept by an earlier version of the client: "sending", with no mark of whether it went.
    const earlier = first.MsgStore.add(P, { dir: "out", content: "kept by an earlier version", status: "sending", destHash: P, lxmfTicket: newNotificationTicket() });

    // The next session, over the same storage: its connect decides them before anything else (tab_lock.test.mjs).
    const next = session(await first.reload());
    next.know(peer);
    await settle();
    next.self._decideStoppedSends();
    const ticket = dm(next, goneOut.id).lxmfTicket;
    assert.match(ticket, /^[0-9a-f]{16}$/);
    assert.deepEqual(pick(dm(next, goneOut.id), ["status", "waitFor", "stamping"]), { status: UNCONFIRMED, waitFor: null, stamping: false },
        "gone out, with no answer: unconfirmed");
    assert.deepEqual(next.self._pendingTickets.get(ticket), { contactHash: P, messageId: goneOut.id, onProof: null },
        "its delivery-notification ticket waited on again (§9)");
    assert.deepEqual(pick(dm(next, neverWent.id), ["status", "waitFor", "resumed"]), { status: "queued", waitFor: "init", resumed: true },
        "never went: it carries on at the registration, as the same message");
    assert.equal(dm(next, earlier.id).status, UNCONFIRMED, "no mark (an earlier version's): it may have gone, so it is unconfirmed");
    assert.deepEqual(next.self._pendingTickets.get(earlier.lxmfTicket), { contactHash: P, messageId: earlier.id, onProof: null });
    assert.equal(next.sent.length, 0, "deciding sends nothing");

    // The registration: the one that never went goes, as the same message; nothing of the others.
    next.self._dispatchQueued();
    await until(() => next.sent.length === 1 && dm(next, neverWent.id).status === "sending", "the carried-on DM handed on");
    assert.equal(next.sent[0].message.hashHex, neverWentHash, "the same message: its first packing's hash");

    // A delivery notification that comes later, for the one that had gone out: delivered (§9).
    await next.receive(await lxm(peer, next.own, "", new Map([[Field.TICKET, ticket]])));
    assert.equal(dm(next, goneOut.id).status, "proved", "the notification that came later proves it");
    assert.equal(next.self._pendingTickets.has(ticket), false);

    // A reconnect: this session's own DM, still on its way, is untouched; nothing of an unconfirmed one goes.
    const live = sendDm(next, P, "this session's own");
    await until(() => dm(next, live.id)?.wentOut === true, "this session's DM handed to the network");
    next.self._decideStoppedSends();
    next.self._dispatchQueued();
    await settle();
    assert.deepEqual([dm(next, live.id).status, dm(next, earlier.id).status], ["sending", UNCONFIRMED], "a send of this session's is never decided");
    assert.deepEqual(next.sent.map((s) => s.message.hashHex), [neverWentHash, dm(next, live.id).lxmfHash],
        "the carried-on DM and this session's own: nothing of an unconfirmed one");

    // The session after that: still nothing goes by itself; what the last one sent, gone out with no answer, is unconfirmed now.
    const third = session(await next.reload());
    third.know(peer);
    await settle();
    third.self._decideStoppedSends();
    third.self._dispatchQueued();
    await settle();
    assert.deepEqual([goneOut, neverWent, earlier, live].map((m) => dm(third, m.id).status), ["proved", UNCONFIRMED, UNCONFIRMED, UNCONFIRMED]);
    assert.equal(third.sent.length, 0, "nothing of an unconfirmed DM goes by itself");
    for (const m of [earlier, live]) assert.equal(third.self._pendingTickets.get(dm(third, m.id).lxmfTicket)?.messageId, m.id, "waited on at every connect");
});

test("a Group post a stopped session left on its way, at the next connect: the members its envelope went out to are unconfirmed; those it had not gone to get it at the registration, they alone; Send again goes to the unconfirmed members alone, each the envelope it had; the post's status follows its members'", async () => {
    const storage = memoryStorage();
    const [me, m1, m2, m3] = await Promise.all([Identity.create(), Identity.create(), Identity.create(), Identity.create()]);
    const [M1, M2, M3] = [m1, m2, m3].map(lxmfHash);
    const first = session(await groupClient({ me, storage, name: "You" }));
    // M3's key is not held yet: its envelope waits for it (_waitForGroupPeer) and is not packed when the session stops.
    first.know(m1).know(m2);
    const group = first.GroupStore.create("Unconfirmed", [M1, M2, M3]);
    for (const member of [M1, M2, M3]) first.GroupStore.updateMember(group.groupId, member, "accepted");
    await settle();
    const post = (u) => u.GroupMsgStore.get(group.groupId).find((m) => m.dir === "out");
    const states = (u) => Object.fromEntries([M1, M2, M3].map((member) => [member, post(u).sends?.[member]?.state]));
    void first.self.sendGroupMessage(group.groupId, "to the group");
    await until(() => post(first)?.sends?.[M1]?.state === "out" && post(first).sends[M2]?.state === "out", "the post handed to the network for M1 and M2");
    assert.deepEqual([post(first).status, post(first).targets, states(first)], ["sending", [M1, M2, M3], { [M1]: "out", [M2]: "out", [M3]: undefined }],
        "(fixture) on its way: out to M1 and M2, not packed for M3");
    const envelopeHash = Object.fromEntries(first.sent.map((s) => [s.to, s.message.hashHex]));
    assert.deepEqual(Object.keys(envelopeHash).sort(), [M1, M2].sort());

    // The next session: its connect decides the post.
    const next = session(await first.reload());
    next.know(m1).know(m2).know(m3);
    await settle();
    next.self._decideStoppedSends();
    assert.deepEqual([post(next).status, post(next).waitFor, states(next)], ["queued", "init", { [M1]: UNCONFIRMED, [M2]: UNCONFIRMED, [M3]: undefined }],
        "out to M1 and M2 with no answer: unconfirmed for them; it carries on to M3, who it had not gone to");
    assert.equal(next.sent.length, 0, "deciding sends nothing");

    // The registration: to M3 alone.
    next.self._dispatchQueued();
    await until(() => next.sent.length === 1, "the post handed on for M3");
    assert.deepEqual(next.sent.map((s) => s.to), [M3], "to the member it had not gone to, and no other");
    assert.equal(post(next).status, "sending");
    next.sent[0].prove();
    await until(() => post(next).sends[M3]?.state === "confirmed", "M3's envelope delivered");
    assert.deepEqual([post(next).status, states(next)], [UNCONFIRMED, { [M1]: UNCONFIRMED, [M2]: UNCONFIRMED, [M3]: "confirmed" }],
        "confirmed for M3, unconfirmed for M1 and M2: the post is unconfirmed");

    // Send again: to M1 and M2 alone, each the envelope it had (its time, name and group name: its hash).
    void next.self.sendAgain(group.groupId, post(next).id);
    await until(() => next.sent.length === 3, "the post sent again to M1 and M2");
    const again = next.sent.slice(1);
    assert.deepEqual(again.map((s) => s.to).sort(), [M1, M2].sort(), "to the unconfirmed members alone");
    for (const s of again) assert.equal(s.message.hashHex, envelopeHash[s.to], "the envelope it had: the same hash");
    assert.equal(post(next).status, "sending");
    for (const s of again) s.prove();
    await until(() => post(next).status === "sent", "the post sent once every member confirmed it");
    assert.deepEqual(states(next), { [M1]: "confirmed", [M2]: "confirmed", [M3]: "confirmed" });
});

test("a channel post a stopped session left on its way, at the next connect: gone out, unconfirmed, until the node's echo of it shows it sent and its kept bytes go; not gone out, published at the registration, and only it", async () => {
    const storage = memoryStorage();
    const me = await Identity.create();
    const first = session(await groupClient({ me, storage, name: "You" }));
    await settle();
    // Gone out: its publish handed to rfed.link, no answer. Behind it (posts publish one at a time, rfed's send
    // chain), one not gone out yet when the session stops.
    void first.self.sendChannelMessage(CH, "gone out");
    void first.self.sendChannelMessage(CH, "never went");
    const posts = (u) => u.ChannelMsgStore.get(CH);
    await until(() => first.link.publishes.length === 1 && posts(first).length === 2, "the first post's publish handed on");
    const [goneOut, neverWent] = posts(first);
    const published = first.link.publishes[0];
    assert.deepEqual(pick(goneOut, ["content", "status", "wentOut", "postWire"]), { content: "gone out", status: "sending", wentOut: true, postWire: toHex(wireOf(published)) },
        "(fixture) gone out, the bytes it went with kept");
    assert.deepEqual(pick(neverWent, ["content", "status", "wentOut"]), { content: "never went", status: "sending", wentOut: false }, "(fixture) not gone out");

    const next = session(await first.reload());
    await settle();
    next.self._decideStoppedSends();
    const kept = (id) => posts(next).find((m) => m.id === id);
    assert.deepEqual(pick(kept(goneOut.id), ["status", "postWire"]), { status: UNCONFIRMED, postWire: goneOut.postWire }, "gone out, no answer: unconfirmed, its bytes kept");
    assert.deepEqual(pick(kept(neverWent.id), ["status", "waitFor"]), { status: "queued", waitFor: "init" }, "not gone out: it carries on");

    // The registration: the one that never went is published, and only it.
    next.self._dispatchQueued();
    await until(() => next.link.publishes.length === 1 && kept(neverWent.id).wentOut === true, "the carried-on post's publish handed on");
    assert.equal((await channelLxmUnpack(CH, wireOf(next.link.publishes[0])))?.content, "never went");
    assert.equal(kept(neverWent.id).status, "sending");
    assert.equal(kept(goneOut.id).status, UNCONFIRMED, "the unconfirmed one is not published by itself");

    // The node's echo of the unconfirmed post (in a push or a pull): sent, its bytes let go.
    assert.equal(await next.self._handleChannelPacket(wireOf(published)), true, "the echo, held");
    assert.deepEqual(pick(kept(goneOut.id), ["status", "postWire"]), { status: "sent", postWire: undefined });
    assert.equal(next.link.publishes.length, 1);
});

test("Send again of an unconfirmed channel post publishes the very bytes it first went with; the node's answer shows it sent and lets them go; a post that is sent is not sent again", async () => {
    const storage = memoryStorage();
    const me = await Identity.create();
    const first = session(await groupClient({ me, storage, name: "You" }));
    await settle();
    void first.self.sendChannelMessage(CH, "send me again");
    await until(() => first.link.publishes.length === 1 && first.ChannelMsgStore.get(CH)[0]?.wentOut === true, "the publish handed on");
    const { id } = first.ChannelMsgStore.get(CH)[0];

    const next = session(await first.reload());
    await settle();
    next.self._decideStoppedSends();
    const kept = () => next.ChannelMsgStore.get(CH).find((m) => m.id === id);
    assert.equal(kept().status, UNCONFIRMED);
    const sending = next.self.sendAgain(CH, id);
    await until(() => next.link.publishes.length === 1, "the post's publish, again");
    assert.deepEqual(next.link.publishes[0].bytes, first.link.publishes[0].bytes, "the very bytes: the same post, which a node that has it answers without storing it again (RFed.md §4.2)");
    assert.equal(kept().status, "sending");
    next.link.publishes[0].answer([true]);
    await sending;
    assert.deepEqual(pick(kept(), ["status", "postWire"]), { status: "sent", postWire: undefined });
    await assert.rejects(next.self.sendAgain(CH, id), /^Error: Only a message whose delivery was not confirmed can be sent again$/);
    assert.equal(next.link.publishes.length, 1);
});

test("Send again refuses a send that is not unconfirmed, and any while the exchange is down: nothing goes, nothing changes; once the exchange is back, an unconfirmed DM goes again as the same message", async () => {
    const storage = memoryStorage();
    const [me, peer] = await Promise.all([Identity.create(), Identity.create()]);
    const P = lxmfHash(peer);
    const dm = (u, id) => u.MsgStore.get(P).find((m) => m.id === id);
    const first = session(await groupClient({ me, storage, name: "You" }));
    first.know(peer);
    await settle();
    const goneOut = sendDm(first, P, "gone out");
    await until(() => dm(first, goneOut.id)?.wentOut === true, "handed to the network");
    const firstHash = dm(first, goneOut.id).lxmfHash;

    const next = session(await first.reload());
    next.know(peer);
    await settle();
    next.self._decideStoppedSends();
    const live = sendDm(next, P, "this session's own");
    await until(() => dm(next, live.id)?.wentOut === true, "this session's DM handed to the network");
    const proved = next.MsgStore.add(P, { dir: "out", content: "proved", status: "proved", destHash: P });
    const sent = next.sent.length;
    const before = () => next.MsgStore.get(P).map((m) => JSON.stringify(m));
    const stored = before();

    // Not unconfirmed: on its way, or delivered.
    for (const m of [live, proved]) {
        await assert.rejects(next.self.sendAgain(P, m.id), /^Error: Only a message whose delivery was not confirmed can be sent again$/, m.content);
    }
    // The exchange down: refused, saying why; the DM stays unconfirmed, and is no send of this session's.
    next.self._exchangeIsDown = () => true;
    await assert.rejects(next.self.sendAgain(P, goneOut.id), /^Error: The exchange is down: send it again once it is back$/);
    assert.deepEqual([before(), next.sent.length, next.self._liveSends.has(goneOut.id)], [stored, sent, false], "nothing went, nothing changed");

    // Back: it goes again, as the same message.
    next.self._exchangeIsDown = () => false;
    await next.self.sendAgain(P, goneOut.id);
    await until(() => next.sent.length === sent + 1, "sent again");
    assert.equal(next.sent.at(-1).message.hashHex, firstHash, "the same message: its hash the one it first went with");
    assert.equal(dm(next, goneOut.id).status, "sending");
    assert.equal(next.self._liveSends.has(goneOut.id), true, "a send of this session's now: no later connect of it decides it");
});

// ── e. the bubble, in the real page ────────────────────────────────────────

const htaccess = readFileSync(new URL("./.htaccess", import.meta.url), "utf8");
const POLICY = htaccess.match(/^\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s+"([^"]+)"\s*$/m)[1];
/** The files .htaccess sets it on (the <FilesMatch> around it): the page and the session's worker script. */
const POLICY_FILES = new RegExp(htaccess.match(/<FilesMatch "([^"]+)">\s*\n\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s/)[1]);

const BOOT_TESTS = process.env.RETICHAT_BOOT_TESTS === "1";
const chromiumTest = BOOT_TESTS ? test
    : (name, fn) => test(name, { skip: "RETICHAT_BOOT_TESTS is not 1: run `npm run test:full` (deploy.sh always does)" }, fn);

/** Playwright's Chromium, every host name but this machine's and esm.sh's unresolvable; or null when the test was
 *  skipped for want of it. */
async function launchChromium(t) {
    let chromium;
    try {
        ({ chromium } = createRequire(new URL("../test-harnesses/distro-pipeline/package.json", import.meta.url))("playwright"));
    } catch {
        t.skip("no Playwright in ../test-harnesses/distro-pipeline");
        return null;
    }
    try {
        return await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost , EXCLUDE esm.sh"] });
    } catch (e) {
        if (/Executable doesn't exist/i.test(e?.message ?? "")) { t.skip("Playwright has no Chromium installed"); return null; }
        throw e;
    }
}

/** The page from this directory, index.html with the nodes' policy, and a config.json naming an exchange on this
 *  server that registers the page and answers each exchange with nothing to deliver. */
async function servePageAndExchange() {
    const ROOT = fileURLToPath(new URL(".", import.meta.url));
    const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".png": "image/png", ".json": "application/json" };
    const json = (res, body) => res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(body));
    const server = createServer(async (req, res) => {
        const path = new URL(req.url, "http://x").pathname;
        if (path === "/config.json") { json(res, { exchangeUrl: `http://127.0.0.1:${server.address().port}/exchange` }); return; }
        if (path.startsWith("/exchange/")) {
            for await (const chunk of req) void chunk;
            // A PHP node without signed registration answers the challenge 404, on which the page registers unsigned.
            if (path === "/exchange/v1/interfaces/challenge") { res.writeHead(404).end(); return; }
            if (path === "/exchange/v1/interfaces/register") {
                json(res, { interface_id: "f".repeat(32), session_token: "e".repeat(64), max_batch_packets: 64, max_packet_bytes: 500, idle_exchange_interval_ms: 100 });
                return;
            }
            if (path === "/exchange/v1/interfaces/exchange") { json(res, { delivery_packets: [], delivery_batch_id: null, idle_exchange_interval_ms: 100 }); return; }
            res.writeHead(200).end();
            return;
        }
        const file = join(ROOT, path.endsWith("/") ? `${path}index.html` : path);
        try {
            const data = await readFile(file);
            res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "cache-control": "no-store",
                ...(POLICY_FILES.test(basename(file)) ? { "content-security-policy": POLICY } : {}) }).end(data);
        } catch {
            res.writeHead(404).end();
        }
    });
    await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
    return { origin: `http://127.0.0.1:${server.address().port}`, close() { server.closeAllConnections(); server.close(); } };
}

/** A failure bound for a test step: `promise`, or a failure naming `what` if it has not settled in 10 s. */
function within(promise, what) {
    let timer;
    const bound = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what}: not within 10 s`)), 10_000); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
}

chromiumTest("the real page: an unconfirmed DM's bubble says so and offers Send again, which asks RnsClient.sendAgain for that chat and that message; a delivery notification that comes later proves it, and the note and the button go", async (t) => {
    const browser = await launchChromium(t);
    if (!browser) return;
    const served = await servePageAndExchange();
    const { origin } = served;
    const peer = await Identity.create();
    const P = lxmfHash(peer);
    const TICKET = newNotificationTicket();
    const ID = "gone-out-dm";
    const record = { id: ID, dir: "out", content: "gone out, no answer", status: "sending", wentOut: true, destHash: P, lxmfTicket: TICKET, timestamp: Date.now() - 60_000 };
    try {
        const context = await browser.newContext({ serviceWorkers: "block" });
        const elsewhere = [];
        await context.route("**/*", (route) => {
            const u = new URL(route.request().url());
            if (u.origin === origin || (u.protocol === "https:" && u.hostname === "esm.sh")) return route.continue();
            elsewhere.push(route.request().url());
            return route.abort("blockedbyclient");
        });
        // No shared worker: the tab runs the session itself (LXMF_BEHAVIOUR.md §11.1, a supported mode), so the
        // test reaches its RnsClient (RetichatTest.client), as channel_send_status_page.test.mjs does.
        await context.addInitScript(() => { delete globalThis.SharedWorker; });
        // A session that stopped with a DM gone out and no answer (wentOut), as its storage keeps it.
        await context.addInitScript((seed) => {
            if (sessionStorage.getItem("seeded")) return;
            for (const [k, v] of Object.entries(seed)) localStorage.setItem(`retichat_${k}`, JSON.stringify(v));
            sessionStorage.setItem("seeded", "1");
        }, {
            identity_private_key: "11".repeat(64),
            contacts_v2: [{ destHash: P, publicKey: toHex(peer.publicKey), hidden: false, allowlisted: true, localName: "Peer",
                messageName: null, messageNameAt: null, announceName: null, legacyName: null, isDistro: false }],
            [`msg_${P}`]: [record],
        });
        const page = await context.newPage();
        const pageErrors = [], dialogs = [];
        page.on("pageerror", (e) => pageErrors.push(e.message));
        page.on("dialog", (d) => { dialogs.push(d.message()); d.dismiss().catch(() => {}); });
        await page.goto(`${origin}/index.html`);
        await within(page.waitForFunction(() => window.RetichatTest?.state().status === "online", null, { timeout: 0 }), "the page online on its exchange");
        assert.equal(await page.evaluate(() => typeof globalThis.SharedWorker), "undefined", "(fixture) the tab runs the session");

        await page.evaluate((hash) => window.RetichatTest.app.openChat(hash), P);
        const bubble = () => page.evaluate((id) => {
            const row = document.querySelector(`.msg-row[data-msg-id="${id}"]`);
            if (!row) return null;
            const mark = row.querySelector(".msg-status");
            const box = row.querySelector(".msg-unconfirmed");
            const button = box?.querySelector("button.msg-send-again");
            return {
                status: mark?.getAttribute("data-msg-status") ?? null, mark: mark?.textContent ?? null,
                note: box?.querySelector(".msg-attach-note")?.textContent ?? null,
                button: button ? { text: button.textContent, disabled: button.disabled } : null,
            };
        }, ID);
        await within(page.waitForFunction((id) => document.querySelector(`.msg-row[data-msg-id="${id}"]`), ID, { timeout: 0 }), "the DM's bubble");
        assert.deepEqual(await bubble(), { status: UNCONFIRMED, mark: "?", note: unconfirmedText(record, "dm"), button: { text: "Send again", disabled: false } },
            "decided at the connect: unconfirmed, saying so, with Send again");
        assert.deepEqual(await page.evaluate((ticket) => window.RetichatTest.client._pendingTickets.get(ticket) ?? null, TICKET),
            { contactHash: P, messageId: ID, onProof: null }, "its ticket waited on again");

        // Send again: RnsClient.sendAgain, for the open chat and that message. Held here, refusing: the composer
        // says why, and the button can be pressed again.
        await page.evaluate(() => {
            window.__sendAgain = [];
            window.RetichatTest.client.sendAgain = (...args) => { window.__sendAgain.push(args); return Promise.reject(new Error("held by the test")); };
        });
        await page.locator(`.msg-row[data-msg-id="${ID}"] button.msg-send-again`).click();
        await within(page.waitForFunction(() => document.getElementById("composer-notice")?.textContent === "Not sent again: held by the test", null, { timeout: 0 }),
            "the refusal said in the composer");
        assert.deepEqual(await page.evaluate(() => window.__sendAgain), [[P, ID]], "RnsClient.sendAgain(the chat, the message), once");
        assert.deepEqual((await bubble()).button, { text: "Send again", disabled: false }, "refused: it can be pressed again");

        // The delivery notification comes later (§9): proved, and the note and the button go.
        await page.evaluate(([ticket, from]) => window.RetichatTest.client._onDeliveryNotification({
            message: { sourceHash: Uint8Array.from(from.match(/../g).map((h) => parseInt(h, 16))), fields: new Map([[0x0c, ticket]]) },
        }), [TICKET, P]);
        await within(page.waitForFunction((id) => document.querySelector(`.msg-row[data-msg-id="${id}"] .msg-status`)?.getAttribute("data-msg-status") === "proved", ID, { timeout: 0 }),
            "the bubble proved");
        assert.deepEqual(await bubble(), { status: "proved", mark: "✓✓", note: null, button: null }, "no longer unconfirmed: the note and Send again gone");

        assert.deepEqual([dialogs, pageErrors, elsewhere], [[], [], []], "no dialog, no error, nothing left this machine but esm.sh");
        await context.close();
    } finally {
        await browser.close();
        served.close();
    }
});
