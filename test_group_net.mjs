/**
 * Test support (not a test, not deployed): web clients that talk to each
 * other in one process, over the real shipped code, for the group statuses
 * and keys tests (RFed-spec Group.md, "Member statuses and keys").
 *
 * A client (`groupClient`) is what connect() builds, as far as groups go:
 * lib/lxmf's client (LxmfClient, on an endpoint of lxmf-tests/helpers.js's
 * Medium) given the real PrivacyFilter as its `filter` and `accept`, the
 * app's record of each message it hands over (_recordOf) and the real
 * message handler behind it (_takeLxmfMessage), the real _handleGroupMessage
 * and the methods it calls, and the real send path (sendGroupInvites,
 * sendGroupAccept, sendGroupLeave, sendGroupStatus, _fanoutGroupEnvelope,
 * _sendGroupEnvelope, _deliverGroupEnvelope), over the real ContactStore,
 * GroupStore, GroupMsgStore, PrivacyFilter and MsgStore, extracted from
 * app.js and compiled over stubs (test_app_source.mjs). The keys lib/lxmf
 * checks signatures with are its endpoint's, given it as the page gives them
 * (lxmfKeysToRemember at the start, _rememberLxmfKey after).
 *
 * Stubbed at the edge only. Sending: what the app hands lib/lxmf's `send`
 * (a packed message, `direct` or `propagated`) is recorded (`sent`, via
 * "packet" or "resource" as lib/lxmf would carry it, or "propagation")
 * instead of transmitted, and the transport records each path request.
 * Receiving: `receive(packed)` hands the message to lib/lxmf's client as an
 * opportunistic packet on its lxmf.delivery destination, whose proof, when
 * lib/lxmf sends it, is recorded (`proofs`); each side signs, verifies and
 * decides for real. `network(...)` carries what one client sent to the
 * client it is for, and proves it to the sender.
 *
 * `switched` is the page before (false) or after (true) the switch, around
 * 2026-10-26 (GROUP_ENTRIES_IN_RETICHAT_FIELD): the form group entries are
 * sent in, and whether an unverifiable accept or leave counts or is held.
 *
 * Nothing here waits on a clock: delivery is a microtask or a macrotask
 * round (settle), never a timer that decides a result. What a client does
 * is asynchronous (WebCrypto, lib/lxmf): await settle() before reading what
 * an act changed when the act itself is not awaited. know() gives the key to
 * the client's endpoint asynchronously too (the endpoint holds it after the
 * next settle), and network.drop() discards only what was sent by then:
 * settle first. The methods' environments are app.js's imports (appImports)
 * under the stubs here, so they follow app.js.
 */
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { Identity, LINK_MDU } from "./lib/reticulum/index.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { OutgoingMessage, packMessage, readMessage, validityOf, memoryStore } from "./lib/lxmf/index.js";
import { Medium, addClient } from "./lxmf-tests/helpers.js";
import { addressHexOf } from "./lib/hashes.js";
import { messageRecord } from "./lib/retichat_message.js";
import * as DN from "./lib/display_name.js";
import { applyGroupFields, GROUP_ENTRIES } from "./lib/retichat_field.js";
import { NameLedger } from "./lib/name_ledger.js";
import { KnownSiblings, HeldGroupArrivals, FilteredInvites, DistroLeftGroups } from "./lib/group_distro.js";
import {
    app, build, constValue, fn, memoryStorage, compileMethod, appImports, GROUP_STATUS_METHODS, groupStatusEnv, GROUP_SELF_METHODS,
    groupSelfEnv, GROUP_DISTRO_METHODS, GROUP_SYNC_METHODS, groupSyncEnv, RECORD_METHODS, recordEnv, GROUP_SEND_METHODS,
} from "./test_app_source.mjs";

export { Identity };

/** Every name app.js imports, as the page binds it (test_app_source.mjs
 *  appImports): the ground every environment below is spread over, so a
 *  method that starts using another import of app.js finds it here. */
const IMPORTS = await appImports();

/** The old top-level group fields (0xA0-0xA8; lib/retichat_field.js
 *  GROUP_ENTRIES' `legacy`), by their old names. */
export const GROUP_FIELDS = Object.freeze({
    GROUP_ID: 0xA0, GROUP_MEMBERS: 0xA1, GROUP_NAME: 0xA2, GROUP_ACTION: 0xA3, GROUP_SENDER: 0xA4,
    GROUP_RELAY_SEEN: 0xA5, GROUP_RELAY_FOR: 0xA6, GROUP_RELAY_DONE: 0xA7, GROUP_MEMBER_KEYS: 0xA8,
});
assert.deepEqual(Object.values(GROUP_FIELDS), GROUP_ENTRIES.map((e) => e.legacy), "GROUP_FIELDS are the old fields of lib/retichat_field.js");

/** The lxmf.delivery address (hex) of an identity (lib/reticulum). */
export const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
export const hex = (b) => Buffer.from(b).toString("hex");
export const quiet = { log() {}, warn() {}, error() {} };

/** Where the app code of every client logs (the `console` its methods are
 *  compiled with): nowhere, unless logLines is listening. */
const appSink = { line: null };
const toSink = (...a) => appSink.line?.(a.map(String).join(" "));
const appLog = { log: toSink, warn: toSink, error: toSink };

/** Every line logged while `run` runs: by the app code of any client
 *  (appLog) and by the shared modules it runs over (the stores, the privacy
 *  filter, msgpack_keys.js: the global console). */
export async function logLines(run) {
    const lines = [];
    const push = (...a) => lines.push(a.map(String).join(" "));
    const saved = { log: console.log, warn: console.warn, error: console.error };
    appSink.line = (line) => lines.push(line);
    Object.assign(console, { log: push, warn: push, error: push });
    try {
        await run();
    } finally {
        Object.assign(console, saved);
        appSink.line = null;
    }
    return lines;
}

/** The medium every client's endpoint is on (lxmf-tests/helpers.js), and the
 *  app's own work in flight on any client (`track`), which settle waits for. */
const medium = new Medium();
const live = new Set();
function track(value) {
    if (!value || typeof value.then !== "function") return value;
    live.add(value);
    const done = () => live.delete(value);
    value.then(done, done);
    return value;
}

/** The RnsClient of every client: the chains its received messages, Distro
 *  blobs and held decisions are taken in, which settle waits for too. */
const selves = new Set();
const chainsOf = () => [...selves].flatMap((s) => [s._messageChain, s._distroBlobs, s._heldDecisions]);

/** Waits until no client has anything in flight: lib/lxmf's clients and
 *  their endpoints (Medium.settle), every promise an app method of any
 *  client returned, and every client's chains. */
export async function settle() {
    for (let i = 0; i < 10000; i++) {
        await new Promise((r) => setImmediate(r));
        await medium.settle();
        const chains = chainsOf();
        await Promise.allSettled([...live, ...chains]);
        if (live.size > 0 || chainsOf().some((c, j) => c !== chains[j])) continue;
        await new Promise((r) => setImmediate(r));
        if (live.size === 0 && chainsOf().every((c, j) => c === chains[j])) return;
    }
    throw new Error("the group network did not settle");
}

/** A top-level function of app.js, compiled over `env`, with its own parameter list. */
export function appFunction(name, env) {
    const m = app.match(new RegExp(`\\nfunction ${name}\\(([^)]*)\\)`));
    assert.ok(m, `function ${name} is missing from app.js`);
    return fn(name, m[1], env);
}

/** shouldProcessGroupMessage as app.js defines it, over groupTrustsSource and
 *  GROUP_ACTIONS_THAT_RELAY. */
export function groupRule() {
    const groupTrustsSource = appFunction("groupTrustsSource", {});
    const GROUP_ACTIONS_THAT_RELAY = constValue("GROUP_ACTIONS_THAT_RELAY");
    return { groupTrustsSource, GROUP_ACTIONS_THAT_RELAY,
        shouldProcessGroupMessage: appFunction("shouldProcessGroupMessage", { groupTrustsSource, GROUP_ACTIONS_THAT_RELAY }) };
}

let clock = Date.now() / 1000;
/** A message's full packing (lib/lxmf packMessage) from `from` to `to` (each
 *  an identity or an lxmf.delivery hash), signed by `signer` (`from` unless
 *  a forger says otherwise; needed when `from` is a hash): destination |
 *  source | signature | payload, as a Buffer. A fixed `timestamp` makes it
 *  reproducible. */
export async function lxm(from, to, content, fields = new Map(), { signer = from, timestamp = null, title = "" } = {}) {
    const message = await packMessage({
        source: signer,
        destinationHash: fromHex(typeof to === "string" ? to : lxmfHash(to)),
        sourceHash: fromHex(typeof from === "string" ? from : lxmfHash(from)),
        timestamp: timestamp ?? (clock += 1),
        title,
        content,
        fields,
    });
    return Buffer.from(message.packed);
}

/** A full packing as its recipient's app records it (lib/lxmf readMessage,
 *  lib/retichat_message.js messageRecord), its signature checked under
 *  `signer` (an identity; none: the source unknown). */
export async function recordOf(packed, signer = null) {
    const message = await readMessage(Uint8Array.from(packed));
    return messageRecord({ message, validity: await validityOf(message, signer) });
}

/** One group control message's fields, in the old top-level form (what a
 *  build from before the switch sends) with the entries given. */
export function oldFields(entries) {
    const f = GROUP_FIELDS;
    const names = { id: f.GROUP_ID, members: f.GROUP_MEMBERS, name: f.GROUP_NAME, action: f.GROUP_ACTION, sender: f.GROUP_SENDER, keys: f.GROUP_MEMBER_KEYS };
    return new Map(Object.entries(entries).filter(([, v]) => v != null).map(([k, v]) => [names[k], v]));
}

/** The same entries in the Retichat field 0xD1 (keys 1-9, ascending), what a
 *  build after the switch sends. */
export function newFields(entries) {
    const keys = { id: 1, members: 2, name: 3, action: 4, sender: 5, keys: 9 };
    const map = new Map(Object.entries(entries).filter(([, v]) => v != null).map(([k, v]) => [keys[k], v]).sort((a, b) => a[0] - b[0]));
    return new Map([[0xD1, map]]);
}

/** The send path's methods that resolve only once the network has carried
 *  what they sent (or a peer is reachable): their own work is tracked where
 *  it is done (packMessage, _rememberLxmfKey), never their waiting. */
const WAITS_FOR_THE_NETWORK = new Set([
    "sendGroupInvites", "_sendGroupInviteChunks", "sendGroupAccept", "sendGroupLeave", "sendGroupStatus", "sendGroupMessage",
    "_dispatchGroupMessage", "_fanoutGroupEnvelope", "_sendGroupEnvelope", "_deliverGroupEnvelope", "_waitForGroupPeer", "_ensureGroupLink",
]);

/** Compile `signatures` onto `target` over `env`, the promises of each
 *  method but those waiting for the network tracked for settle. */
function put(target, env, signatures) {
    for (const signature of signatures) {
        const name = signature.replace(/^async /, "").split("(")[0];
        const method = compileMethod(signature, env)(target);
        target[name] = WAITS_FOR_THE_NETWORK.has(name) ? method : (...args) => track(method(...args));
    }
}

/** lib/lxmf's packMessage, its work tracked for settle. */
const trackedPackMessage = (...args) => track(packMessage(...args));

/** The top-level functions of app.js the stores and handlers call. */
const PAGE_FUNCTIONS = {
    attachmentPreview: appFunction("attachmentPreview", {}),
    legacyNoticeActor: appFunction("legacyNoticeActor", {}),
};

/**
 * A web client (async). `me` is its identity (made when none is given);
 * `storage` is the localStorage it runs over (a reload is another client over
 * the same storage); `filter` is the Settings "Privacy filter" switch;
 * `switched` is the page after the switch; `name` the Message Display Name;
 * `distro` the identity of the distro D this device holds (GROUPS-DISTRO-DESIGN.md),
 * none unless given; `DistroManager.set(identity)` gives it up or replaces it.
 */
export async function groupClient({ me = null, storage = memoryStorage(), filter = false, switched = false, name = null, creates = true, distro = null } = {}) {
    me ??= await Identity.create();
    const { sGet, sSet } = storage;
    if (filter && sGet("filterStrangers") === null) sSet("filterStrangers", true);
    const own = lxmfHash(me);
    const pubKey = toHex(me.publicKey);
    const events = [];
    const Harness = { recordInbound() {}, event: (kind, detail) => events.push({ kind, detail }), error() {} };
    // RnsClient, as far as groups go: its methods are compiled onto it below.
    const self = { get ownHash() { return this._lxmf?.addressHex ?? null; } };
    selves.add(self);
    const ContactStore = build("ContactStore", { ...IMPORTS, sGet, sSet, Date, PeerRatchets: { rowAdded() {} } });
    ContactStore.init();
    const GroupStore = build("GroupStore", {
        ...IMPORTS, sGet, sSet, crypto: globalThis.crypto, Date, IdMgr: { hash: null }, ownLxmfDestinationHash: () => own,
    });
    GroupStore.init();
    const PrivacyFilter = build("PrivacyFilter", { ...IMPORTS, sGet, sSet, ContactStore, GroupStore, Harness, RnsClient: self, ...groupRule() });
    PrivacyFilter.init();
    const MsgStore = build("MsgStore", { sGet, sSet, Harness, Date, attachmentPreview: PAGE_FUNCTIONS.attachmentPreview });
    // The distro this device holds (lib/distro.js, as far as groups read it).
    const DistroManager = {
        _id: distro,
        get has() { return this._id !== null; },
        get identity() { return this._id; },
        get lxmfDeliveryHash() { return this._id ? lxmfHash(this._id) : null; },
        get pubKey() { return this._id ? toHex(this._id.publicKey) : null; },
        set(identity) { this._id = identity; },
    };
    const KnownSiblingsStore = new KnownSiblings({ get: sGet, set: sSet });
    const IdMgr = { has: true, id: me, pubKey, hash: me.hashHex };
    const GroupMsgStore = build("GroupMsgStore", { sGet, sSet, Date, ContactStore, ...PAGE_FUNCTIONS });

    // lib/lxmf's client, with the privacy filter as connect() gives it.
    const side = await addClient(medium, name ?? own.slice(0, 8), {
        identity: me,
        store: memoryStore(),
        filter: (asked) => PrivacyFilter.lxmfFilter(asked),
        accept: (asked) => PrivacyFilter.lxmfAccept(asked),
    });
    const lxmf = side.client;

    // What the transport edge records: path requests, what lib/lxmf was
    // given to send (as it would carry it), the proofs this client's
    // lib/lxmf sent, the relays and the fallbacks armed.
    const paths = [], sent = [], proofs = [], relays = [], propagated = [], links = [];
    const edge = {
        get address() { return lxmf.address; },
        get addressHex() { return lxmf.addressHex; },
        send(message, { method = "auto" } = {}) {
            const outgoing = new OutgoingMessage(message);
            const via = method === "propagated" ? "propagation" : message.packed.length <= LINK_MDU ? "packet" : "resource";
            outgoing.methods.push(via === "propagation" ? "propagated" : "direct");
            // The network proves what it carried (network.pump): delivered
            // for a direct message, taken by the node for a propagated one.
            const entry = { to: toHex(message.destinationHash), bytes: Buffer.from(message.packed), via, message, outgoing,
                prove: () => (via === "propagation" ? outgoing._sent() : outgoing._deliveredBy("direct")) };
            sent.push(entry);
            if (via === "propagation") propagated.push(entry);
            // No recipient here asks a stamp (LXMF_BEHAVIOUR.md §8.4), so
            // there is none to make: the send starts, and `ready` settles,
            // a microtask later, as lib/lxmf's does.
            Promise.resolve().then(() => { if (!outgoing.done) outgoing._ready(); });
            // Once ready (its stamp made, when it takes one), it is handed
            // to the network, as lib/lxmf hands it: its `going` (§11.1).
            outgoing.ready.then(() => outgoing._going(via === "propagation" ? "propagated" : "direct"), () => {});
            return outgoing;
        },
        // No recipient asks a stamp, and none gave a ticket (§8.4).
        ticketFor: () => null,
        costAskedBy: () => null,
        async linkTo(hash) { links.push(toHex(hash)); },
        async closeLinkTo() {},
    };
    const fallbacks = [];
    Object.assign(self, {
        _lxmf: edge,
        _endpoint: side.endpoint,
        _requestPath: (hash) => { paths.push(hash); },
        _onMsg: [], _pendingTickets: new Map(),
        // The sends this session made (LXMF_BEHAVIOUR.md §11.1).
        _liveSends: new Set(),
        _groupPathsRequested: new Set(), _groupPeerReady: new Set(), _groupPeerWaiters: new Map(),
        _messageChain: Promise.resolve(), _distroBlobs: Promise.resolve(), _heldDecisions: Promise.resolve(),
        // The DMs whose stamp is being made (§8.4; App._deleteContact reads it).
        _stampingSends: new Map(),
        _groupFallbacks: { schedule: (key) => { fallbacks.push(key.slice(0, key.indexOf(":"))); return true; }, prove() {} },
        _performGroupRelay: (...a) => { relays.push(a); },
        _handleDistroIdentityTransfer() {},
        _keepAttachments() {},
        _initialized: true,
        _exchangeIsDown: () => false,
    });

    const HeldGroupArrivalsStore = new HeldGroupArrivals({ get: sGet, set: sSet });
    const FilteredInvitesStore = new FilteredInvites({ get: sGet, set: sSet });
    const DistroLeftStore = new DistroLeftGroups({ get: sGet, set: sSet });
    const DistroSeen = build("DistroSeen", { sGet, sSet });
    DistroSeen.init();
    put(self, { ...IMPORTS, ...groupSelfEnv({ DistroManager, KnownSiblingsStore, IdMgr, own, shortHash: DN.shortHash }), GroupStore }, GROUP_SELF_METHODS);

    const receiveEnv = {
        ...IMPORTS, ...recordEnv(), ...groupStatusEnv({ GROUP_ENTRIES_IN_RETICHAT_FIELD: switched }), ...PAGE_FUNCTIONS,
        GroupStore, GroupMsgStore, ContactStore, PrivacyFilter, MsgStore, RnsClient: self, console: appLog, Date, Harness,
        ownLxmfDestinationHash: () => own, DistroManager, KnownSiblingsStore,
        HeldGroupArrivalsStore, FilteredInvitesStore, DistroLeftStore, DistroSeen, packMessage: trackedPackMessage,
        DISTRO_ATTACHMENT_PLACEHOLDER: constValue("DISTRO_ATTACHMENT_PLACEHOLDER"),
    };
    put(self, receiveEnv, [
        ...RECORD_METHODS, "_takeLxmfMessage(lxmfMsg)", "_onDeliveryNotification({ message })",
        "_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)", ...GROUP_STATUS_METHODS,
        "_rememberGroupMemberKeys(memberKeys, mine = null)", ...GROUP_DISTRO_METHODS,
        "_handleDistroBlob(distroHash, blob)", "async _handleDistroBlobNow(distroHash, blob)",
    ]);

    const NameLedgerStore = new NameLedger({ get: sGet, set: sSet });
    const sendEnv = {
        ...IMPORTS, GroupStore, ContactStore, console: appLog, Date, Harness,
        applyGroupFields: (fields, group) => applyGroupFields(fields, group, switched),
        IdMgr, NameLedgerStore, OwnNames: { message: name },
        crypto: globalThis.crypto, ownLxmfDestinationHash: () => own, DistroManager, GroupMsgStore, packMessage: trackedPackMessage,
    };
    put(self, sendEnv, [
        "async sendGroupInvites(groupId, groupName, memberHashes)", "_buildGroupInvites(groupId, groupName, memberHashes)",
        "async _sendGroupInviteChunks(invites)", "async sendGroupAccept(groupId)", "async sendGroupLeave(groupId)",
        "async sendGroupStatus(groupId, memberHash)", "_ownGroupMemberKey(signer = null)", "_groupMemberKeys(memberHashes, signer = null)",
        "createGroup(groupName, memberHashes)", "async sendGroupMessage(groupId, content)", "async _dispatchGroupMessage(groupId, outMsg)",
        ...GROUP_SEND_METHODS,
        "_decideMessageName(sourceHex, recipientHex)", "_requestGroupPeer(memberHash)", "_waitForGroupPeer(memberHash)",
        "_markGroupPeerReady(memberHash, { fresh = true } = {})", "async _ensureGroupLink(memberHash, publicKeyHex)",
    ]);

    // The group sync (GROUPS-DISTRO-DESIGN.md §10, §11). What the user's
    // action owes the distro is recorded (`owed`, as _oweDistro is given it:
    // packed and signed by D), and carried to every device of D by
    // network.syncs; the outbox and its proof are distro_sent_sync's.
    const owed = [];
    self._oweDistro = (entry) => { owed.push(entry); };
    self._sealForDistroSync = async () => ({});
    put(self, { ...receiveEnv, ...sendEnv, ...groupSyncEnv(), Harness }, [
        ...GROUP_SYNC_METHODS, 'async _oweDistroMessage({ fields, title = "", content = "", label, entry })',
    ]);

    // The user's own acts, as the page runs them.
    const alerts = [], confirms = [];
    const page = { state: { activeHash: null }, renders: 0, render() { page.renders++; } };
    const pageEnv = {
        ...IMPORTS, GroupStore, ContactStore, GroupMsgStore, console: appLog, RnsClient: self, confirm: (text) => { confirms.push(text); return true; },
        HeldGroupArrivalsStore,
        alert: (m) => alerts.push(m), document: { body: { classList: { remove() {} } } },
    };
    put(page, pageEnv, ["async _acceptGroupInvite(groupId)", "_declineGroupInvite(groupId)", "_leaveGroup(groupId)", "_quitGroup(groupId, how)",
        "_deleteGroupFromDevice(groupId)", "_groupActionsReady()"]);

    // connect(): each message lib/lxmf hands over is recorded (_recordOf)
    // and taken (_takeLxmfMessage), one after another; a delivery
    // notification goes to _onDeliveryNotification.
    const emitted = [];
    lxmf.on("message", (event) => {
        self._messageChain = track(self._messageChain
            .then(() => self._recordOf(event))
            .then((record) => { emitted.push(record); return self._takeLxmfMessage(record); })
            .catch((e) => console.error(`[retichat] A received message could not be taken: ${e?.stack ?? e}`)));
    });
    lxmf.on("notification", (event) => self._onDeliveryNotification(event));
    // The keys LXMF signatures are checked against, as connect() gives them
    // (lxmfKeysToRemember: the identity's, the distro's, every contact's).
    const keys = appFunction("lxmfKeysToRemember", { IdMgr, DistroManager, ContactStore, fromHex, addressHexOf })();
    for (const publicKey of keys) await self._rememberLxmfKey(publicKey);

    const client = {
        me, own, pubKey, storage, switched, filter, name,
        ContactStore, GroupStore, GroupMsgStore, PrivacyFilter, MsgStore, Harness, events,
        lxmf, endpoint: side.endpoint, self, page, alerts, confirms, paths, sent, proofs, relays, fallbacks, emitted, propagated, links,
        DistroManager, KnownSiblingsStore, NameLedgerStore, HeldGroupArrivalsStore, FilteredInvitesStore, DistroLeftStore, DistroSeen, owed,
        /** What the distro path returned for each blob given it, in order. */
        distroKept: [],
        /** Deliver `packed` (a full packing, destination first) as an
         *  opportunistic packet to lib/lxmf's client: signatures are checked
         *  against the keys its endpoint holds. */
        async receive(packed) {
            await settle();
            lxmf.delivery.emit("packet", { plaintext: Uint8Array.from(packed.subarray(16)), hops: 1, prove: async () => { proofs.push(packed); } });
            await settle();
        },
        /** Deliver `packed` (a full packing addressed to the distro this
         *  device holds) as RFed fans it out: the blob D | D.encrypt(the
         *  rest), handed to the distro path (_handleDistroBlob). */
        async receiveDistro(packed) {
            await settle();
            const D = DistroManager.lxmfDeliveryHash;
            const blob = Buffer.concat([Buffer.from(D, "hex"), await DistroManager.identity.encrypt(Uint8Array.from(packed.subarray(16)))]);
            client.distroKept.push(await self._handleDistroBlob(D, blob));
            await settle();
        },
        /** Hold `other`'s key, as a contact with it would (a client, or an identity). */
        know(other) {
            const hash = other.own ?? lxmfHash(other);
            const publicKey = other.pubKey ?? toHex(other.publicKey);
            const row = ContactStore.keep(hash, publicKey);
            if (!row.publicKey) { row.publicKey = publicKey; ContactStore._save(); }      // a row kept without a key gets it
            self._rememberLxmfKey(fromHex(publicKey));
            return client;
        },
        /** Every peer is reachable: a path is known for each hash given. */
        reachable(...hashes) {
            for (const h of hashes) self._markGroupPeerReady(h.own ?? h);
            return client;
        },
        /** The status of member `hash` in group `groupId` as this client holds it. */
        status: (groupId, hash) => GroupStore.get(groupId)?.members.get(hash),
        /** The group's system notices, [text, actor]. */
        notices: (groupId) => GroupMsgStore.get(groupId).filter((m) => m.dir === "system").map((m) => [m.content, m.actor ?? null]),
        held: () => GroupStore.heldChanges().map((e) => [e.src, e.action]),
        /** Another client over the same storage, as after a reload (async). */
        reload: (options = {}) => groupClient({ me, storage, filter, switched, name, distro: DistroManager.identity, ...options }),
        /** The messages sent, as their recipient's app records them (async;
         *  no keys needed): the signature checked under the device's key, or
         *  `signer`'s. */
        decoded: async (from = 0, signer = me) => Promise.all(sent.slice(from).map(async ({ to, bytes, via }) =>
            ({ to, via, bytes, message: await recordOf(bytes, signer) }))),
    };
    return client;
}

/**
 * The clients on one network: what one sends (its `sent`) is delivered to the
 * client it is addressed to, as an opportunistic packet. Nothing is
 * delivered until a pump says so, so a test decides what arrives, and when:
 *   pump(from, { to, skip })  deliver what `from` has sent and not yet
 *                             delivered, in order: to `to` only when given,
 *                             never to those in `skip`; the rest stays queued.
 *   drop(from, { to })        discard what `from` has queued (for `to`, when
 *                             given): it never arrives.
 *   run()                     pump everyone until nothing new is sent
 *                             (answers included).
 * pump and run return what was delivered, [recipient hash, bytes].
 */
export function network(...clients) {
    const byHash = new Map(clients.map((c) => [c.own, c]));
    // Mail to a distro D reaches every device holding D, through RFed's fan-out.
    const holders = (hash) => clients.filter((c) => c.DistroManager.has && c.DistroManager.lxmfDeliveryHash === hash);
    const cursor = new Map(clients.map((c) => [c, 0]));
    const queued = new Map(clients.map((c) => [c, []]));
    const collect = (from) => {
        while (cursor.get(from) < from.sent.length) {
            queued.get(from).push(from.sent[cursor.get(from)]);
            cursor.set(from, cursor.get(from) + 1);
        }
    };
    const syncCursor = new Map(clients.map((c) => [c, 0]));
    const wanted = (entry, to, skip) => (!to || entry.to === (to.own ?? to)) && !skip.some((s) => (s.own ?? s) === entry.to);
    return {
        byHash,
        queue: (from) => (collect(from), queued.get(from).slice()),
        async pump(from, { to = null, skip = [] } = {}) {
            await settle();
            collect(from);
            const delivered = [];
            const rest = [];
            for (const entry of queued.get(from)) {
                const target = byHash.get(entry.to);
                const devices = target ? [] : holders(entry.to);
                if ((!target && devices.length === 0) || !wanted(entry, to, skip)) { rest.push(entry); continue; }
                if (target) await target.receive(entry.bytes);
                for (const d of devices) if (!skip.some((s) => s === d)) await d.receiveDistro(entry.bytes);
                entry.prove?.();
                delivered.push([entry.to, entry.bytes]);
            }
            queued.set(from, rest);
            await settle();
            return delivered;
        },
        /** Deliver what `from` has owed its distro and not yet delivered
         *  (its group syncs, `owed`), as RFed fans it out: to every device
         *  holding that distro, `from` included (its echo), but those in
         *  `skip`. Returns the entries delivered. */
        async syncs(from, { skip = [] } = {}) {
            await settle();
            const delivered = [];
            while (syncCursor.get(from) < from.owed.length) {
                const entry = from.owed[syncCursor.get(from)];
                syncCursor.set(from, syncCursor.get(from) + 1);
                const bytes = Buffer.from(entry.packed, "base64");
                for (const d of holders(entry.distro)) if (!skip.includes(d)) await d.receiveDistro(bytes);
                delivered.push(entry);
            }
            await settle();
            return delivered;
        },
        drop(from, { to = null } = {}) {
            collect(from);
            queued.set(from, queued.get(from).filter((entry) => !wanted(entry, to, [])));
        },
        async run(limit = 30) {
            for (let i = 0; i < limit; i++) {
                let moved = 0;
                for (const c of clients) moved += (await this.pump(c)).length;
                if (moved === 0) return;
            }
            throw new Error("the network did not settle");
        },
    };
}
