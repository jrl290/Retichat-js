/**
 * THE PRIVACY FILTER — which received LXMF messages the web client keeps,
 * and what a dropped one costs.
 *
 * Parity target: iOS UserPreferences.filterStrangers, ChatRepository.swift
 * allowlistDecision / groupMessagePolicy; Android DeliveryPolicy.kt (the
 * same rule). The phones turn the filter on by default; the web does not
 * (departure decided by James 2026-10-01), and the tests below that are
 * about the filter turn it on as the Settings switch does (stores()). With
 * the filter on, a DM is kept only from an allowlisted contact, a group
 * invite only from an allowlisted source, any other group message when the
 * group exists here; a distro identity transfer is offered whoever sent it;
 * distro fan-out is never filtered.
 *
 * James's group model (2026-10-01) holds whether the filter is on or off:
 * membership is the creator's list, fixed; accept, reject and leave are
 * each member's own; reject and leave are final; relay requests only from
 * accepted members of a joined group. "Own" means signed: a group action
 * whose LXMF signature does not verify is dropped, and an accept or leave
 * from a member whose key is not here yet is held until the key arrives.
 *
 * "Drop costs nothing" (James, 2026-09-30): lib/lxmf's client asks the
 * filter on the decrypted bytes (the source, bytes 0..16 of the plaintext)
 * before it proves or reads anything, then again after the read and before
 * the proof (LXMF_BEHAVIOUR.md §7.4: its `filter` and `accept` hooks,
 * PrivacyFilter.lxmfFilter and lxmfAccept). A source that is neither
 * allowlisted nor a member here (a stranger) is looked at only as far as its
 * group entries: a group message for a group held here is kept, as iOS keeps
 * it, and anything else is dropped. A dropped message gets no proof, no
 * read, no ticket remembered, no row, no name and no bubble. On every path:
 * opportunistic packets, link packets, link Resources (transferred first:
 * the source is inside) and messages fetched from the propagation node
 * (still purged).
 *
 * Also here: the migration's one-time allowlisting of held groups' members,
 * and the Identity screen's hint for receiving a distro identity.
 *
 * These run the real shipped code: lib/lxmf's client (LxmfClient, on an
 * endpoint of lxmf-tests/helpers.js's Medium, its links, Resources and a
 * propagation node there) given the real PrivacyFilter as its `filter` and
 * `accept`, as connect() gives them, and ContactStore, GroupStore,
 * PrivacyFilter, MsgStore, the app's record of each message (_recordOf), the
 * message handler (_takeLxmfMessage), the group handler, sendMessage and
 * _handleDistroBlob extracted from app.js and compiled over stubs; a decline
 * sent and received runs on test_group_net.mjs's clients, whose send path is
 * the real one too.
 *
 * Run: node --test privacy_filter.test.mjs
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { Buffer } from "node:buffer";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { concat, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { Context, DestinationType, PacketType } from "./lib/reticulum/index.js";
import { decodePacket, encodePacket } from "./lib/reticulum/packet.js";
import {
    memoryStore, readMessage, validityOf, readDeliveryAppData, transientIdOf, isDeliveryNotification, notificationTicketOf, Field,
} from "./lib/lxmf/index.js";
import { Medium, addClient, addNode } from "./lxmf-tests/helpers.js";
import { addressHexOf, sha256 } from "./lib/hashes.js";
import { groupInfoOf } from "./lib/retichat_message.js";
import * as LXMF from "./lib/message_fields.js";
import * as DN from "./lib/display_name.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { isRefusal, refuseAsPython } from "./lib/msgpack_keys.js";
import { readChannelSync } from "./lib/channel_sync.js";
import { readGroupSync, groupEntriesOf, groupEntriesOfPayload } from "./lib/group_sync.js";
import {
    app, methodBody, objectLiteral, compile, compileMethod, install, installMethods, build, fn, constValue, methodName,
    GROUP_STATUS_METHODS, groupStatusEnv, installGroupSelf, RECORD_METHODS, recordEnv,
    failOnSilentThrows,
} from "./test_app_source.mjs";
import {
    groupClient, settle as settleClients, lxm, lxmfHash, hex, quiet, appFunction, groupRule, GROUP_FIELDS, Identity,
} from "./test_group_net.mjs";

failOnSilentThrows();

// ── fixtures ────────────────────────────────────────────────────────────────

function memory() {
    const data = new Map();
    return {
        data,
        sGet: (k) => (data.has(k) ? JSON.parse(data.get(k)) : null),
        sSet: (k, v) => data.set(k, JSON.stringify(v)),
    };
}
const FIELD_TICKET = 0x0C;
const TICKET = "0123456789abcdef";
/** `n` new identities (lib/reticulum). */
const identities = (n) => Promise.all(Array.from({ length: n }, () => Identity.create()));

/** The media the recipients are on, and the app's own work in flight on
 *  any of them (`track`): settle waits for both. */
const media = new Set();
const live = new Set();
function track(value) {
    if (!value || typeof value.then !== "function") return value;
    live.add(value);
    const done = () => live.delete(value);
    value.then(done, done);
    return value;
}
/** Waits until nothing is in flight: lib/lxmf's clients and their endpoints
 *  on every recipient's medium, test_group_net.mjs's clients, and every
 *  promise an app method of a recipient returned. Nothing waits on a clock. */
async function settle() {
    for (let i = 0, still = 0; i < 10000; i++) {
        await new Promise((r) => setImmediate(r));
        for (const medium of media) await medium.settle();
        await settleClients();
        if (live.size > 0) {
            still = 0;
            await Promise.allSettled([...live]);
            continue;
        }
        if (++still === 2) return;
    }
    throw new Error("the recipients did not settle");
}

/** `signatures` compiled onto `target` over `env` (compileMethod: a default
 *  may read `this.`), the promise of each tracked for settle. */
function put(target, env, signatures) {
    for (const signature of signatures) {
        const method = compileMethod(signature, env)(target);
        target[methodName(signature)] = (...args) => track(method(...args));
    }
    return target;
}

/** A method compiled over `env` (call the result with `self`), its body
 *  found after its whole signature: for a signature whose last parameter
 *  has a destructured default (`{ fresh = true } = {}`), test_app_source.mjs's
 *  methodBody looks for the body's brace five characters before the
 *  signature's end and takes the default's `{}` for the body, which compiles
 *  an empty method. */
function compileWhole(signature, env) {
    const at = app.indexOf(`\n    ${signature} {`);
    assert.notEqual(at, -1, `${signature} is missing from app.js`);
    const open = at + `\n    ${signature} `.length;
    let depth = 0;
    let close = -1;
    for (let i = open; i < app.length && close < 0; i++) {
        if (app[i] === "{") depth++;
        else if (app[i] === "}" && --depth === 0) close = i;
    }
    const body = app.slice(open + 1, close).replaceAll("this.", "self.");
    const list = signature.slice(signature.indexOf("(") + 1, signature.lastIndexOf(")")).replaceAll("this.", "self.");
    const names = Object.keys(env);
    const f = new Function(...names, "self", ...(list ? [list] : []), signature.startsWith("async ") ? `return (async () => {${body}})();` : body);
    return (self) => (...args) => f(...names.map((n) => env[n]), self, ...args);
}
/** _markGroupPeerReady as app.js defines it. */
const MARK_READY = "_markGroupPeerReady(memberHash, { fresh = true } = {})";

/** What PrivacyFilter reads besides the page's stores: its helpers from
 *  lib/ and the group rule (groupRule). */
function privacyEnv({ sGet, sSet, ContactStore, GroupStore, Harness, RnsClient }) {
    return {
        sGet, sSet, ContactStore, GroupStore, Harness, Buffer, RnsClient, toHex, groupInfoOf, groupEntriesOf,
        distroControlType: LXMF.distroControlType, distroSentCopyFromFields: LXMF.distroSentCopyFromFields,
        distroTransferKeyFromFields: LXMF.distroTransferKeyFromFields, DISTRO_TRANSFER_TYPE: LXMF.DISTRO_TRANSFER_TYPE, ...groupRule(),
    };
}

/** The real ContactStore, GroupStore, PrivacyFilter and MsgStore over one
 *  storage, as a page load builds them. The web's filter is off unless the
 *  user turns it on (James, 2026-10-01); most tests here are about what it
 *  does when on, so `filter` (true by default) is stored first, as the
 *  Settings switch stores it, unless the storage already holds a choice.
 *  `filter: null` stores nothing: the page as a user who never touched the
 *  switch loads it. `RnsClient` is what PrivacyFilter.lxmfAccept asks for
 *  the app's record of a message (_recordOf). */
function stores(me, storage = memory(), { filter = true, RnsClient = {} } = {}) {
    const events = [];
    const Harness = { recordInbound() {}, event: (kind, detail) => events.push({ kind, detail }), error() {} };
    const { sGet, sSet } = storage;
    if (filter !== null && sGet("filterStrangers") === null) sSet("filterStrangers", filter);
    const ContactStore = build("ContactStore", {
        sGet, sSet, Date, toHex, fromHex, readDeliveryAppData,
        migrateContact: DN.migrateContact, contactName: DN.contactName, shortHash: DN.shortHash,
        cleanDisplayName: DN.clean, acceptMessageNameAt: DN.acceptMessageNameAt,
        PeerRatchets: { rowAdded() {} },
    });
    ContactStore.init();
    const GroupStore = build("GroupStore", {
        sGet, sSet, Buffer, crypto: globalThis.crypto, Date, IdMgr: { hash: null },
        ownLxmfDestinationHash: () => lxmfHash(me),
    });
    GroupStore.init();
    const PrivacyFilter = build("PrivacyFilter", privacyEnv({ sGet, sSet, ContactStore, GroupStore, Harness, RnsClient }));
    PrivacyFilter.init();
    const MsgStore = build("MsgStore", { sGet, sSet, Harness, Date });
    const drops = () => events.filter((e) => e.kind === "privacy-drop").map((e) => e.detail);
    return { storage, Harness, events, drops, ContactStore, GroupStore, PrivacyFilter, MsgStore };
}

/**
 * A web client receiving: lib/lxmf's client (LxmfClient, on a medium of its
 * own) given the real PrivacyFilter as its `filter` and `accept`, as
 * connect() gives them, and behind it, as connect() hooks them, the app's
 * record of each message it hands over (_recordOf) and the real message
 * handler (_takeLxmfMessage). The keys LXMF signatures are checked against
 * are its endpoint's, given as the page gives them: the stored ones as
 * connect() starts (lxmfKeysToRemember), later ones as the page learns them
 * (_rememberLxmfKey: `learn`, `hold`). So a message from a source whose key
 * this client holds is "validated", or "invalid" when that key did not sign
 * it, and one from a source whose key it does not hold is "unknown".
 *
 * What lib/lxmf asks of the hooks is seen as it is asked, and answered by
 * the real PrivacyFilter unchanged: `asks` (each look at a source, with the
 * filter's answer), `peeks` (each look into a stranger's fields, lib/lxmf's
 * peekFields) and `reads` (each message lib/lxmf read and checked: it asks
 * its `accept` of that message, and of no other).
 */
async function recipient({ me = null, storage, filter = true } = {}) {
    me ??= await Identity.create();
    const self = {
        ownHash: lxmfHash(me), _onMsg: [], _pendingTickets: new Map(), groups: [], transfers: [],
        _messageChain: Promise.resolve(), _heldDecisions: Promise.resolve(), _keepAttachments() {},
    };
    const s = stores(me, storage, { filter, RnsClient: self });
    self._handleGroupMessage = (...a) => { self.groups.push(a); };
    self._handleDistroIdentityTransfer = (...a) => { self.transfers.push(a); };
    const medium = new Medium();
    media.add(medium);
    const asks = [], peeks = [], reads = [];
    const side = await addClient(medium, lxmfHash(me).slice(0, 8), {
        identity: me,
        store: memoryStore(),
        filter: (asked) => {
            const peek = asked.peekFields;
            const verdict = s.PrivacyFilter.lxmfFilter({ ...asked, peekFields: () => { const fields = peek(); peeks.push(fields); return fields; } });
            asks.push({ src: asked.sourceHex, method: asked.method, verdict });
            return verdict;
        },
        accept: (asked) => { reads.push(asked); return s.PrivacyFilter.lxmfAccept(asked); },
    });
    self._endpoint = side.endpoint;
    put(self, { ...recordEnv(), ContactStore: s.ContactStore }, RECORD_METHODS);
    install(self, {
        Buffer, console: quiet, RnsClient: self, ContactStore: s.ContactStore, MsgStore: s.MsgStore,
        distroTransferKeyFromFields: LXMF.distroTransferKeyFromFields, sentTimeMs, Field,
    }, ["_takeLxmfMessage(lxmfMsg)"]);
    // connect(): each message lib/lxmf hands over is recorded (_recordOf)
    // and taken (_takeLxmfMessage), one after another.
    const emitted = [];
    side.client.on("message", (event) => {
        self._messageChain = track(self._messageChain
            .then(() => self._recordOf(event))
            .then((record) => { emitted.push(record); return self._takeLxmfMessage(record); })
            .catch((e) => console.error(`[retichat] A received message could not be taken: ${e?.stack ?? e}`)));
    });
    // The keys the page gives the endpoint as connect() starts
    // (lxmfKeysToRemember: the identity's, every stored contact's).
    const keys = appFunction("lxmfKeysToRemember", {
        IdMgr: { has: true, id: me }, DistroManager: { has: false }, ContactStore: s.ContactStore, fromHex, addressHexOf,
    })();
    for (const publicKey of keys) await self._rememberLxmfKey(publicKey);
    const proofs = [];
    return {
        me, ...s, self, emitted, proofs, asks, peeks, reads, medium, side, client: side.client, endpoint: side.endpoint,
        /** An opportunistic packet: what lib/reticulum's lxmf.delivery hands
         *  lib/lxmf once it has decrypted it (source | signature | payload). */
        packet(packed) {
            side.client.delivery.emit("packet", { plaintext: Uint8Array.from(packed.subarray(16)), hops: 1, prove: async () => { proofs.push(packed); } });
        },
        /** `id`'s key given to lib/lxmf's endpoint, as the page gives a key
         *  it keeps (_rememberLxmfKey: a contact added with it, an invite's
         *  keys, an announce). */
        learn: (id) => self._rememberLxmfKey(id.publicKey),
        /** `id`'s key held here: a hidden row with it, as a co-member's is
         *  kept, and given to the endpoint. */
        async hold(id) {
            const row = s.ContactStore.keep(lxmfHash(id), hex(id.publicKey));
            await self._rememberLxmfKey(id.publicKey);
            return row;
        },
        /** `packed` as lib/lxmf hands it to the app: read, its signature
         *  checked under the key the endpoint holds, then the app's record
         *  of it (_recordOf). */
        async recordOf(packed) {
            const message = await readMessage(Uint8Array.from(packed));
            const known = side.endpoint.known(message.sourceHash);
            return self._recordOf({ message, validity: await validityOf(message, known ? known.identity : null), method: "opportunistic" });
        },
    };
}

/** A delivery link to `r` (its lxmf.delivery), opened by another endpoint
 *  on its medium as a sender opens one: `a.send` sends a link packet that
 *  asks for its proof, `a.sendResource` a Resource; `wire.a` and `wire.b`
 *  are the packets each end sent on the link since it came up (`a` the
 *  sender, `b` the recipient), read by their headers. */
async function deliveryLink(r) {
    const side = r.medium.add("a sender");
    await side.endpoint.remember({ publicKey: r.me.publicKey, name: "lxmf.delivery" });
    const link = side.endpoint.openLink(r.client.address);
    await settle();
    assert.ok(link.isUp, "the delivery link is up");
    const from = { a: side.sent.length, b: r.side.sent.length };
    const onLink = (raws) => raws.map((raw) => decodePacket(raw)).filter((p) => p && toHex(p.destination) === link.idHex);
    return {
        link,
        a: {
            send: (packed) => link.send(Uint8Array.from(packed), { expectProof: true }),
            sendResource: (packed) => link.sendResource(Uint8Array.from(packed)),
        },
        wire: { get a() { return onLink(side.sent.slice(from.a)); }, get b() { return onLink(r.side.sent.slice(from.b)); } },
    };
}
/** A Resource sent on a delivery link, its transfer finished. */
async function transferred(resource, label) {
    await settle();
    assert.equal(resource.state, "complete", label);
    await resource.done;
    await settle();
}

/** Count the reads from now on (msgpack, hash and signature check): lib/lxmf
 *  asks its `accept` of every message it read, and of no other. */
function watchParses(r) {
    const from = r.reads.length;
    return { get length() { return r.reads.length - from; } };
}

const named = (name, fields = []) => new Map([[0xD1, new Map([[0, Buffer.from(name)]])], ...fields]);
const ticketed = (fields = []) => new Map([...fields, [FIELD_TICKET, TICKET]]);
const linkReplies = (wire) => wire.b.filter((p) => p.packetType === PacketType.DATA && p.context === Context.NONE);
const linkProofs = (wire) => wire.b.filter((p) => p.packetType === PacketType.PROOF && p.context === Context.NONE);

/** One /get fetch of `packed` messages by lib/lxmf's client (fetch), from a
 *  propagation node on `r`'s medium (lxmf-tests/helpers.js addNode) that
 *  holds them for `r`, each as the LXMF data a sender uploads (the
 *  destination hash, then the rest encrypted to `r`); returns which of them
 *  (1-based) the node no longer holds: those it purged. */
async function fetchPropagated(r, packed) {
    if (!r.node) {
        r.node = await addNode(r.medium, { stampCost: 1, flexibility: 0 });
        await r.client.setPropagationNode(r.node.dest.hash);
        await r.endpoint.remember({ publicKey: r.node.identity.publicKey, name: "lxmf.propagation" });
    }
    const held = r.node.held.get(r.client.addressHex) ?? new Map();
    r.node.held.set(r.client.addressHex, held);
    const ids = [];
    for (const p of packed) {
        const data = concat(Uint8Array.from(p.subarray(0, 16)), await r.me.encrypt(Uint8Array.from(p.subarray(16))));
        const id = toHex(await transientIdOf(data));
        held.set(id, data);
        ids.push(id);
    }
    const run = r.client.fetch();
    await r.medium.advance(10);
    await run;
    await settle();
    return ids.map((id, i) => (held.has(id) ? null : i + 1)).filter((n) => n !== null);
}

// ── off by default on the web, persisted ──────────────────────────────────

test("the filter is off by default on the web (James, 2026-10-01): never touched is off, an explicit on stays on; the Settings toggle is persisted and applied at once", async () => {
    // "on retichat.com I don't want the Privacy Filter on by default". The
    // phones keep on (iOS filterStrangers, Android filter_strangers). Only
    // the Settings switch stores it, so a user who never touched it (nothing
    // stored, the 2026-09-30 build's default on) is off now, and one who
    // turned it on, or off, keeps that.
    const me = await Identity.create();
    const s = memory();
    assert.equal(stores(me, s, { filter: null }).PrivacyFilter.on, false, "off with nothing stored");
    assert.equal(s.sGet("filterStrangers"), null, "and reading it stores nothing");
    stores(me, s, { filter: null }).PrivacyFilter.set(true);
    assert.equal(s.sGet("filterStrangers"), true);
    assert.equal(stores(me, s, { filter: null }).PrivacyFilter.on, true, "the user's explicit on survives a reload");
    stores(me, s, { filter: null }).PrivacyFilter.set(false);
    assert.equal(s.sGet("filterStrangers"), false);
    assert.equal(stores(me, s, { filter: null }).PrivacyFilter.on, false, "a reload keeps it off");
    const junk = memory();
    for (const stored of ["true", 1, "on"]) {
        junk.sSet("filterStrangers", stored);
        assert.equal(stores(me, junk, { filter: null }).PrivacyFilter.on, false, `${JSON.stringify(stored)} is no explicit on`);
    }
    assert.match(app, /\nPrivacyFilter\.init\(\);\n/, "the page reads it at load");

    // A page that never touched it keeps a stranger's DM, proved, as before
    // the filter (and as a phone with the filter off does).
    const r = await recipient({ filter: null });
    assert.equal(r.PrivacyFilter.on, false);
    const stranger = await Identity.create();
    r.packet(await lxm(stranger, r.me, "hello from someone you never added"));
    await settle();
    assert.deepEqual(r.MsgStore.get(lxmfHash(stranger)).map((m) => m.content), ["hello from someone you never added"]);
    assert.equal(r.proofs.length, 1, "proved");
    assert.deepEqual(r.drops(), [], "nothing dropped");

    const settings = methodBody("_renderSettingsModal()");
    assert.match(settings, /h\("h3", \{\}, "Privacy"\)/, "a Privacy section, as on iOS and Android");
    assert.match(settings, /"Privacy filter"/);
    assert.match(settings, /"Only accept messages from contacts you have explicitly added"/, "the natives' words");
    assert.match(settings, /checked: PrivacyFilter\.on,/);
    assert.match(settings, /onChange: \(e\) => \{ PrivacyFilter\.set\(e\.target\.checked\); \}/, "applied on change, no Save needed");
    assert.match(methodBody("async connect()"), /new LxmfClient\(\{\s*endpoint,\s*identity: IdMgr\.id,\s*store: lxmfStore\(ownLxmfDestinationHash\(\)\),\s*filter: \(asked\) => PrivacyFilter\.lxmfFilter\(asked\),\s*accept: \(asked\) => PrivacyFilter\.lxmfAccept\(asked\),/,
        "lib/lxmf's client is built with the filter, so no message arrives before it");
});

// ── the drop costs nothing: every path ─────────────────────────────────────

test("opportunistic: a stranger's packet is dropped before its proof and its parse; a contact's is proved and kept", async () => {
    const r = await recipient();
    const [stranger, friend] = await identities(2);
    const S = lxmfHash(stranger), F = lxmfHash(friend);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    const parses = watchParses(r);

    r.packet(await lxm(stranger, r.me, "hello from nowhere", named("Stranger")));
    await settle();
    assert.equal(r.proofs.length, 0, "no proof");
    assert.equal(parses.length, 0, "never parsed: no msgpack, no signature check");
    assert.equal(r.emitted.length, 0, "the handler never hears of it");
    assert.equal(r.ContactStore.get(S), null, "no row, so no name");
    assert.deepEqual(r.MsgStore.get(S), [], "nothing stored");
    assert.deepEqual(r.drops(), [{ src: S.slice(0, 12), path: "opportunistic", at: "source" }], "the filter saw the 16-byte source");

    r.packet(await lxm(friend, r.me, "hello friend"));
    await settle();
    assert.equal(r.proofs.length, 1, "proved");
    assert.deepEqual(r.MsgStore.get(F).map((m) => m.content), ["hello friend"]);
});

test("opportunistic: a packet the destination could not decrypt is not proved", async () => {
    // RNS Destination.receive calls LXMF only with plaintext; until
    // 2026-09-30 the router proved it and then failed to parse it. Here the
    // packet reaches the client's endpoint: lib/reticulum's lxmf.delivery
    // hands lib/lxmf only what it decrypted.
    const r = await recipient();
    const proofsSent = () => r.side.sent.map((raw) => decodePacket(raw)).filter((p) => p?.packetType === PacketType.PROOF).length;
    const before = proofsSent();
    r.endpoint.receive(encodePacket({ packetType: PacketType.DATA, destinationType: DestinationType.SINGLE, destination: r.client.address,
        context: Context.NONE, data: new Uint8Array(120).fill(7) }));
    await settle();
    const proved = proofsSent() - before;
    assert.equal(proved, 0);
    assert.equal(r.emitted.length, 0);
    assert.deepEqual(r.asks, [], "lib/lxmf never heard of it: not even the filter was asked");
});

test("link packet: a stranger's is never proved, parsed or answered; a contact's is proved", async () => {
    const r = await recipient();
    const { a, wire } = await deliveryLink(r);
    const [stranger, friend] = await identities(2);
    const S = lxmfHash(stranger), F = lxmfHash(friend);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    const parses = watchParses(r);

    await a.send(await lxm(stranger, r.me, "hi there", ticketed([[0xD1, new Map([[0, Buffer.from("Stranger")]])]])));
    await settle();
    assert.equal(wire.a.length, 1, "the stranger's packet went over the link");
    assert.equal(wire.b.length, 0, "and nothing came back: no proof, no ticket reply");
    assert.equal(parses.length, 0, "never parsed");
    assert.equal(r.emitted.length, 0);
    assert.equal(r.ContactStore.get(S), null);
    assert.deepEqual(r.drops(), [{ src: S.slice(0, 12), path: "direct", at: "source" }]);

    await a.send(await lxm(friend, r.me, "hi friend", ticketed()));
    await settle();
    assert.equal(linkProofs(wire).length, 1, "proved once (until 2026-09-30 the link proved it and the router again)");
    assert.equal(linkReplies(wire).length, 0, "and nothing else: LXMF has no ticket reply (lxmf_tickets.test.mjs)");
    assert.deepEqual(r.MsgStore.get(F).map((m) => m.content), ["hi friend"]);
});

test("a packet whose source the filter keeps is proved even when it does not parse (LXMF delivery_packet), on both paths; a stranger's is not", async () => {
    // LXMRouter.py delivery_packet proves before it parses, and LXMF gives
    // link packets to the same function (delivery_link_established). Only
    // the filter's drops go unproved.
    const r = await recipient();
    const [friend, stranger] = await identities(2);
    const F = lxmfHash(friend), S = lxmfHash(stranger);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    const junk = (src) => Buffer.concat([Buffer.from(r.client.address), Buffer.from(src, "hex"), Buffer.alloc(64, 1), Buffer.from([0xc1, 0xc1])]);

    r.packet(junk(F));
    r.packet(junk(S));
    await settle();
    const proved = r.proofs.length;
    assert.equal(proved, 1, "opportunistic: the contact's unparseable packet is proved, the stranger's is not");

    const { a, wire } = await deliveryLink(r);
    await a.send(junk(F));
    await settle();
    assert.equal(linkProofs(wire).length, 1, "link: the contact's unparseable packet is proved, as before 2026-09-30");
    await a.send(junk(S));
    await settle();
    assert.equal(linkProofs(wire).length, 1, "link: the stranger's is not");
    assert.equal(r.emitted.length, 0, "neither is a message");
    assert.deepEqual(r.drops().map((d) => [d.src, d.path]), [[S.slice(0, 12), "opportunistic"], [S.slice(0, 12), "direct"]]);
});

test("a link payload with no plaintext is ignored and never proved, whatever the filter says", async () => {
    // RNS Link.receive calls LXMF only with what it decrypted (RNS/Link.py
    // receive), as lib/reticulum's link does; with the filter off every
    // source passes step 1, so only this keeps the parse-failure proof above
    // off such a payload. Here two link packets that do not decrypt reach
    // the client's end of a delivery link.
    const r = await recipient();
    r.PrivacyFilter.set(false);
    const { link, wire } = await deliveryLink(r);
    for (const data of [new Uint8Array(1), new Uint8Array(96).fill(9)]) {
        r.endpoint.receive(encodePacket({ packetType: PacketType.DATA, destinationType: DestinationType.LINK, destination: link.id, context: Context.NONE, data }));
    }
    await settle();
    assert.equal(linkProofs(wire).length, 0, "never proved");
    assert.deepEqual(r.asks, [], "lib/lxmf never heard of them: the filter was not asked");
    assert.deepEqual(r.drops(), [], "and it is no privacy drop");
});

test("link Resource: a stranger's is transferred (its source is inside) but dropped unparsed, with no ticket reply", async () => {
    const r = await recipient();
    const { a, wire } = await deliveryLink(r);
    const [stranger, friend] = await identities(2);
    const S = lxmfHash(stranger), F = lxmfHash(friend);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    const big = "x".repeat(3000);   // over the link MDU: LXMF sends it as a Resource
    const fromStranger = await lxm(stranger, r.me, big, ticketed());
    const fromFriend = await lxm(friend, r.me, big, ticketed());
    const parses = watchParses(r);

    // An LXMF delivery link is not identified, so the advertisement cannot
    // be judged; the Resource protocol proves it on assembly (RNS/Resource.py).
    await transferred(a.sendResource(fromStranger), "the stranger's Resource");
    assert.equal(parses.length, 0, "never parsed");
    assert.equal(r.emitted.length, 0);
    assert.equal(linkReplies(wire).length, 0, "no ticket reply");
    assert.equal(r.ContactStore.get(S), null);
    assert.deepEqual(r.drops(), [{ src: S.slice(0, 12), path: "direct", at: "source" }]);

    await transferred(a.sendResource(fromFriend), "the contact's Resource");
    assert.equal(r.emitted.length, 1);
    assert.equal(linkReplies(wire).length, 0, "nor a kept one: LXMF has no ticket reply");
    assert.equal(r.MsgStore.get(F)[0].content.length, 3000);
});

test("propagated: a stranger's message is dropped after decryption and before any parse, and still purged from the node", async () => {
    const r = await recipient();
    const [stranger, friend] = await identities(2);
    const S = lxmfHash(stranger), F = lxmfHash(friend);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    const parses = watchParses(r);

    const purged = await fetchPropagated(r, [await lxm(stranger, r.me, "stored for you", named("Stranger")), await lxm(friend, r.me, "stored by a friend")]);
    assert.deepEqual(r.emitted.map((m) => m.content.toString()), ["stored by a friend"]);
    assert.equal(parses.length, 1, "only the contact's message was parsed");
    assert.deepEqual(purged.sort(), [1, 2], "both are reported as had, so the node purges both (LXMRouter.py message_get_response)");
    assert.equal(r.ContactStore.get(S), null);
    assert.deepEqual(r.drops(), [{ src: S.slice(0, 12), path: "propagated", at: "source" }]);
});

test("a filter that throws drops the message, unproved", async () => {
    const [me, friend] = await identities(2);
    const medium = new Medium();
    media.add(medium);
    const side = await addClient(medium, "throwing", {
        identity: me, filter: () => { throw new Error("a bug"); }, accept: () => true,
    });
    const emitted = [];
    side.client.on("message", (m) => emitted.push(m));
    let proved = 0;
    side.client.delivery.emit("packet", { plaintext: Uint8Array.from((await lxm(friend, me, "hi")).subarray(16)), hops: 1, prove: async () => { proved++; } });
    await settle();
    assert.deepEqual([proved, emitted.length], [0, 0]);
    assert.ok(side.log.lines.some((l) => l.level === "error" && /failed/.test(l.message) && /a bug/.test(l.details?.error ?? "")),
        "and says so, on its endpoint's log");
});

// ── the rule ───────────────────────────────────────────────────────────────

test("filter off: a stranger's DM is kept as a conversation, not a contact, and not allowlisted; back on, the next one is dropped", async () => {
    const r = await recipient();
    const stranger = await Identity.create();
    const S = lxmfHash(stranger);
    r.PrivacyFilter.set(false);
    r.packet(await lxm(stranger, r.me, "first", named("Sam")));
    await settle();
    assert.equal(r.proofs.length, 1, "proved");
    assert.deepEqual([r.ContactStore.get(S).hidden, r.ContactStore.isContact(S)], [true, false],
        "a hidden row: a DM makes no contact (James, 2026-10-02), as iOS and Android list no stranger among the contacts");
    assert.deepEqual(r.ContactStore.chats((h) => r.MsgStore.get(h).length > 0).map((c) => c.destHash), [S],
        "the chat list shows the conversation by its message");
    assert.equal(r.ContactStore.allowlisted(S), false, "a plain row, as iOS and Android make for a sender they accept");
    assert.equal(r.ContactStore.get(S).messageName, "Sam", "its name taken");
    assert.equal(r.MsgStore.get(S).length, 1);

    r.PrivacyFilter.set(true);
    r.packet(await lxm(stranger, r.me, "second", named("Samuel")));
    await settle();
    assert.equal(r.proofs.length, 1, "not proved");
    assert.equal(r.MsgStore.get(S).length, 1, "not stored");
    assert.equal(r.ContactStore.get(S).messageName, "Sam", "and its name not taken");
});

test("a co-member who is not allowlisted: group traffic for a held group is kept; listed only in a pending group, its DM and its distro identity transfer are dropped at the look as a stranger's; in a joined group, its DM is dropped after the parse and its transfer offered", async () => {
    const r = await recipient();
    const [inviter, member] = await identities(2);
    const I = lxmfHash(inviter), M = lxmfHash(member);
    const G = "9".repeat(32), OTHER = "8".repeat(32);
    r.GroupStore.addPending(G, "G", I, [M, lxmfHash(r.me)]);
    r.ContactStore.keep(M);                      // its key and names, hidden
    assert.equal(r.ContactStore.allowlisted(M), false);
    const transfer = () => lxm(member, r.me, "", new Map([[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_TRANSFER_TYPE], [LXMF.FIELD_CUSTOM_DATA, "a".repeat(128)]]));

    r.packet(await lxm(member, r.me, "", named("Member", [[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "accept"]])));
    await settle();
    assert.equal(r.proofs.length, 1, "a group message for a group held here passes whoever sends it (groupMessagePolicy)");
    assert.equal(r.self.groups.length, 1, "and reaches the group handler");
    assert.equal(r.ContactStore.get(M).messageName, "Member", "named after the policy kept it");

    // Listed only in a group the user has not accepted, the member is not
    // known (PrivacyFilter.knows; the group trust rule allows nobody an
    // invite lists until the user accepts it): its DM and its distro
    // identity transfer are dropped at the router's look, unparsed and
    // unproved, as a stranger's are. Until 2026-10-01 its transfer put the
    // Import Distro Identity prompt in front of the user.
    assert.equal(r.PrivacyFilter.knows(M), false);
    const parses = watchParses(r);
    r.packet(await lxm(member, r.me, "psst, a DM", named("Renamed")));
    r.packet(await transfer());
    await settle();
    assert.equal(parses.length, 0, "neither is parsed");
    assert.equal(r.proofs.length, 1, "nor proved");
    assert.deepEqual(r.self.transfers, [], "no Import Distro Identity prompt");
    assert.deepEqual(r.MsgStore.get(M), [], "nothing stored");
    assert.equal(r.ContactStore.get(M).messageName, "Member", "a dropped message records no name");
    assert.equal(r.ContactStore.isContact(M), false, "still not listed");

    r.packet(await lxm(member, r.me, "hi", new Map([[GROUP_FIELDS.GROUP_ID, OTHER]])));
    await settle();
    assert.equal(r.proofs.length, 1, "a group message for a group not held here is dropped unproved");

    // A transfer that also names the pending group passes the look as a
    // group message, and is still a transfer: dropped after the parse.
    r.packet(await lxm(member, r.me, "", new Map([[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_TRANSFER_TYPE], [LXMF.FIELD_CUSTOM_DATA, "a".repeat(128)],
        [GROUP_FIELDS.GROUP_ID, G]])));
    await settle();
    assert.deepEqual([r.proofs.length, r.self.transfers.length, r.self.groups.length], [1, 0, 1], "not proved, offered or put in the group");
    assert.equal(parses.length, 1, "parsed: it passed the look as a group message");

    // In a group the user has joined, the member is known: its DM passes
    // step 1, is parsed, and is dropped before the proof (it is not
    // allowlisted); its transfer is offered (iOS, Android).
    r.GroupStore.accept(G);
    assert.equal(r.PrivacyFilter.knows(M), true);
    r.packet(await lxm(member, r.me, "psst, a DM", named("Renamed")));
    await settle();
    assert.equal(parses.length, 2, "the source passed step 1 (a member of a joined group), so it was parsed ...");
    assert.equal(r.proofs.length, 1, "... and then dropped before the proof");
    assert.deepEqual(r.MsgStore.get(M), [], "nothing stored");
    assert.equal(r.ContactStore.get(M).messageName, "Member", "a dropped message records no name");
    r.packet(await transfer());
    await settle();
    assert.equal(r.proofs.length, 2, "a distro identity transfer is offered from a source step 1 knows (iOS, Android)");
    assert.equal(r.self.transfers.length, 1);
    assert.deepEqual(r.drops().map((d) => d.at), ["source", "source", "source", "message", "message"]);
});

test("a co-member's DM over a link or fetched from the node is dropped unproved, unanswered, still purged: after the parse in a joined group, at the look when listed only in a pending one", async () => {
    for (const [joined, at] of [[true, "message"], [false, "source"]]) {
        const r = await recipient();
        const [inviter, member] = await identities(2);
        const M = lxmfHash(member);
        r.GroupStore.addPending("9".repeat(32), "G", lxmfHash(inviter), [M, lxmfHash(r.me)]);
        if (joined) r.GroupStore.accept("9".repeat(32));
        const { a, wire } = await deliveryLink(r);

        await a.send(await lxm(member, r.me, "a DM on a link", ticketed()));
        await settle();
        assert.equal(wire.b.length, 0, "no proof and no ticket reply");
        await transferred(a.sendResource(await lxm(member, r.me, "y".repeat(3000), ticketed())), "the member's Resource");
        assert.equal(linkReplies(wire).length, 0, "no ticket reply for the Resource either");

        const purged = await fetchPropagated(r, [await lxm(member, r.me, "a DM left on the node")]);
        assert.deepEqual(purged, [1], "reported as had, so the node purges it");
        assert.equal(r.emitted.length, 0, "none of the three reached the handler");
        assert.deepEqual(r.MsgStore.get(M), []);
        assert.deepEqual(r.drops().map((d) => [d.path, d.at]), [["direct", at], ["direct", at], ["propagated", at]], joined ? "joined" : "pending");
    }
});

test("a group invite is kept only from an allowlisted contact: a channel poster's or an auto-added stranger's is dropped unproved", async () => {
    const r = await recipient();
    const [poster, stranger, friend] = await identities(3);
    const P = lxmfHash(poster), S = lxmfHash(stranger), F = lxmfHash(friend);
    const invite = (from, groupId) => lxm(from, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, groupId], [GROUP_FIELDS.GROUP_ACTION, "invite"],
        [GROUP_FIELDS.GROUP_MEMBERS, `${lxmfHash(from)},${lxmfHash(r.me)}`]]));
    r.ContactStore.keep(P, hex(poster.publicKey));                       // a channel poster's bound key
    r.ContactStore.add(S);                                              // auto-added while the filter was off
    r.ContactStore.add(F);
    r.ContactStore.allow(F);

    r.packet(await invite(poster, "1".repeat(32)));
    r.packet(await invite(stranger, "2".repeat(32)));
    await settle();
    assert.equal(r.proofs.length, 0, "neither is proved");
    assert.equal(r.self.groups.length, 0, "nor reaches the group handler");
    assert.deepEqual(r.drops().map((d) => [d.src, d.at]), [[P.slice(0, 12), "source"], [S.slice(0, 12), "source"]]);

    r.packet(await invite(friend, "3".repeat(32)));
    await settle();
    assert.equal(r.proofs.length, 1);
    assert.equal(r.self.groups.length, 1, "the contact's invite is processed");
});

test("a group invite from a co-member who is not allowlisted is dropped unproved: at the look while it is listed only in a pending group, by the router at step 2 once the group is joined", async () => {
    // The router's own invite rule (acceptsMessage): the handler's check
    // would drop it too, but only after the router had proved it, telling
    // the inviter the invite was delivered.
    const r = await recipient();
    const [inviter, member] = await identities(2);
    const I = lxmfHash(inviter), M = lxmfHash(member);
    r.GroupStore.addPending("9".repeat(32), "G", I, [M, lxmfHash(r.me)]);
    r.ContactStore.keep(M);                      // a co-member: its key, hidden
    const invite = (groupId) => lxm(member, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, groupId], [GROUP_FIELDS.GROUP_ACTION, "invite"],
        [GROUP_FIELDS.GROUP_MEMBERS, `${M},${lxmfHash(r.me)}`]]));

    r.packet(await invite("3".repeat(32)));
    await settle();
    assert.deepEqual([r.proofs.length, r.self.groups.length], [0, 0], "not proved, not processed");
    assert.deepEqual(r.drops(), [{ src: M.slice(0, 12), path: "opportunistic", at: "source" }],
        "listed only in a pending group, it is not known: dropped at the look, as a stranger's invite");

    r.GroupStore.accept("9".repeat(32));
    r.packet(await invite("4".repeat(32)));
    await settle();
    assert.equal(r.proofs.length, 0, "not proved");
    assert.equal(r.self.groups.length, 0, "never reaches the group handler");
    assert.deepEqual(r.drops().at(-1), { src: M.slice(0, 12), path: "opportunistic", at: "message" }, "a member of a joined group, so dropped after the parse");

    r.ContactStore.allow(M);
    r.packet(await invite("5".repeat(32)));
    await settle();
    assert.equal(r.proofs.length, 1, "once allowlisted, its invite is proved");
    assert.equal(r.self.groups.length, 1, "and processed");
});

// ── a stranger: only a group message for a group held here (iOS) ──────────

/** The real _handleGroupMessage behind `r`'s handler, over its real
 *  GroupStore and ContactStore and a real GroupMsgStore, with the methods an
 *  accept or a leave goes through (GROUP_STATUS_METHODS) and who the user is
 *  in a group (installGroupSelf). */
function withGroupHandler(r, { switched = false } = {}) {
    const GroupMsgStore = build("GroupMsgStore", { sGet: r.storage.sGet, sSet: r.storage.sSet, Date, ContactStore: r.ContactStore });
    const own = () => lxmfHash(r.me);
    r.self._onMsg = [];
    r.self._performGroupRelay = () => {};
    r.self._rememberGroupMemberKeys = () => [];
    r.self._keepAttachments = () => {};
    installGroupSelf(r.self, { GroupStore: r.GroupStore, own: own(), me: r.me });
    const env = {
        ...recordEnv(), ...groupStatusEnv({ GROUP_ENTRIES_IN_RETICHAT_FIELD: switched }),
        GroupStore: r.GroupStore, GroupMsgStore, ContactStore: r.ContactStore, console: quiet, Date, Buffer,
        ownLxmfDestinationHash: own, PrivacyFilter: r.PrivacyFilter, sentTimeMs, Harness: r.Harness,
    };
    r.self._handleGroupMessage = compile("_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)", env)(r.self);
    put(r.self, env, GROUP_STATUS_METHODS);
    return GroupMsgStore;
}

/** Count the filter's looks into a stranger's fields from now on (lib/lxmf's
 *  peekFields, which PrivacyFilter.lxmfFilter asks for a stranger only). */
function watchPeeks(r) {
    const from = r.peeks.length;
    return { get length() { return r.peeks.length - from; } };
}

test("a stranger's group message for a group held here is kept and proved, as iOS keeps it, on every path; named only once kept", async () => {
    // iOS groupMessagePolicy asks only whether the group exists here
    // (ChatRepository.swift shouldProcessGroupMessage); James, 2026-09-30:
    // the web keeps it too. Typically a member someone else's re-invite
    // added, whom this client's member list does not have.
    const r = await recipient();
    const posts = withGroupHandler(r);
    const [member, stranger] = await identities(2);
    const S = lxmfHash(stranger);
    const G = r.GroupStore.create("G", [lxmfHash(member)]).groupId;
    assert.equal(r.PrivacyFilter.knows(S), false, "neither allowlisted nor in any member list here");
    const inG = (extra = []) => new Map([[0xD1, new Map([[0, Buffer.from("Stan")]])], [GROUP_FIELDS.GROUP_ID, G], ...extra]);
    const received = () => posts.get(G).filter((m) => m.dir === "in").map((m) => [m.content, m.srcHash]);
    const parses = watchParses(r);

    r.packet(await lxm(stranger, r.me, "opportunistic", inG()));
    await settle();
    assert.equal(r.proofs.length, 1, "proved");
    assert.equal(parses.length, 1, "parsed once it was seen to be one");
    assert.deepEqual(received(), [["opportunistic", S]], "stored in the group");
    const row = r.ContactStore.get(S);
    assert.deepEqual([row.hidden, row.messageName, r.ContactStore.allowlisted(S), r.ContactStore.isContact(S)],
        [true, "Stan", false, false], "named under §5.2 after the policy kept it (source unknown: fills the empty slot); not a contact");

    // The Retichat-field form of the group id (§10, senders after the switch).
    r.packet(await lxm(stranger, r.me, "new form", new Map([[0xD1, new Map([[1, G]])]])));
    await settle();
    assert.equal(r.proofs.length, 2);

    // A link packet and a link Resource: proved, as any message kept (and
    // nothing else sent back: LXMF has no ticket reply).
    const { a, wire } = await deliveryLink(r);
    await a.send(await lxm(stranger, r.me, "link packet", ticketed([[GROUP_FIELDS.GROUP_ID, G]])));
    await settle();
    assert.equal(linkProofs(wire).length, 1, "the link packet is proved");
    assert.equal(linkReplies(wire).length, 0, "and no ticket reply");
    await transferred(a.sendResource(await lxm(stranger, r.me, "r".repeat(3000), ticketed([[GROUP_FIELDS.GROUP_ID, G]]))), "the stranger's Resource");
    assert.equal(r.emitted.at(-1)?.content.toString(), "r".repeat(3000), "the Resource is kept");
    assert.equal(linkReplies(wire).length, 0, "with no ticket reply");

    // Fetched from the propagation node.
    const purged = await fetchPropagated(r, [await lxm(stranger, r.me, "propagated", inG())]);
    assert.deepEqual(purged, [1]);

    assert.deepEqual(received().map(([c]) => c.slice(0, 16)), ["opportunistic", "new form", "link packet", "r".repeat(16), "propagated"]);
    assert.deepEqual(r.drops(), [], "nothing dropped");
    assert.equal(r.events.filter((e) => e.kind === "privacy-group-stranger").length, 5, "each let in by the look at its group");
});

test("a stranger's other messages are dropped after a look at their group id and action only: no proof, no parse, no ticket reply, no name, no row", async () => {
    const r = await recipient();
    withGroupHandler(r);
    const [member, stranger] = await identities(2);
    const S = lxmfHash(stranger);
    const held = r.GroupStore.create("G", [lxmfHash(member)]).groupId;
    const OTHER = "8".repeat(32);
    const parses = watchParses(r);
    const peeks = watchPeeks(r);
    const transfer = [[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_TRANSFER_TYPE], [LXMF.FIELD_CUSTOM_DATA, "a".repeat(128)]];
    const cases = [
        ["a DM", named("Stranger")],
        ["a DM with an attachment", named("Stranger", [[0x05, [[Buffer.from("a.bin"), Buffer.alloc(150, 1)]]]])],
        ["a group message for a group not held here", named("Stranger", [[GROUP_FIELDS.GROUP_ID, OTHER]])],
        ["an invite to a group held here (an invite needs an allowlisted source)", named("Stranger", [[GROUP_FIELDS.GROUP_ID, held],
            [GROUP_FIELDS.GROUP_ACTION, "invite"], [GROUP_FIELDS.GROUP_MEMBERS, `${S},${lxmfHash(r.me)}`]])],
        ["a distro identity transfer (Add another device is strict)", new Map(transfer)],
    ];
    for (const [label, fields] of cases) r.packet(await lxm(stranger, r.me, label, fields));
    await settle();
    assert.equal(r.proofs.length, 0, "none is proved");
    assert.equal(parses.length, 0, "none is read: no hash, no signature check");
    assert.equal(peeks.length, cases.length, "each was looked at once");
    assert.equal(r.emitted.length, 0);
    assert.equal(r.ContactStore.get(S), null, "no row, so no name");
    assert.deepEqual(r.MsgStore.get(S), []);
    assert.equal(r.self.transfers.length, 0, "no transfer offered");
    assert.deepEqual(r.drops().map((d) => d.at), cases.map(() => "source"));

    // A transfer that also names a held group is let in by the look, then
    // dropped after the parse: still a transfer, still a stranger's.
    r.packet(await lxm(stranger, r.me, "", new Map([...transfer, [GROUP_FIELDS.GROUP_ID, held]])));
    await settle();
    assert.deepEqual([r.proofs.length, r.self.transfers.length, r.emitted.length], [0, 0, 0]);
    assert.deepEqual(r.drops().at(-1), { src: S.slice(0, 12), path: "opportunistic", at: "message" });

    // A link packet with a ticket, a link Resource, a /get: dropped the same.
    const { a, wire } = await deliveryLink(r);
    await a.send(await lxm(stranger, r.me, "a DM on a link", ticketed(named("Stranger"))));
    await settle();
    await transferred(a.sendResource(await lxm(stranger, r.me, "q".repeat(3000), ticketed([[GROUP_FIELDS.GROUP_ID, OTHER]]))), "the Resource");
    assert.equal(linkProofs(wire).length, 0, "no proof on the link");
    assert.equal(linkReplies(wire).length, 0, "no ticket reply");
    const purged = await fetchPropagated(r, [await lxm(stranger, r.me, "left on the node", named("Stranger"))]);
    assert.deepEqual(purged, [1], "still purged from the node");
    assert.equal(parses.length, 1, "only the transfer naming a held group was ever parsed");
    assert.deepEqual(r.drops().slice(-3).map((d) => [d.path, d.at]), [["direct", "source"], ["direct", "source"], ["propagated", "source"]]);
    assert.equal(r.ContactStore.get(S), null);

    // The cheap path is unchanged: a contact's or a member's message is let
    // through on its source alone, with no look at its group entries.
    const friend = await Identity.create();
    r.ContactStore.add(lxmfHash(friend));
    r.ContactStore.allow(lxmfHash(friend));
    const looked = peeks.length;
    r.packet(await lxm(friend, r.me, "a DM", named("Friend", [[GROUP_FIELDS.GROUP_ID, OTHER]])));
    r.packet(await lxm(member, r.me, "in the group", new Map([[GROUP_FIELDS.GROUP_ID, held]])));
    await settle();
    assert.equal(peeks.length, looked, "no look for a source the filter knows");
    assert.equal(r.proofs.length, 1, "the member's group message is proved (the friend's names a group not held here)");
});

test("a stranger's packet let in as a group message but not parseable is not proved; a known source's still is", async () => {
    const r = await recipient();
    const [member, stranger, friend] = await identities(3);
    const G = r.GroupStore.create("G", [lxmfHash(member)]).groupId;
    r.ContactStore.allow(lxmfHash(friend));
    // A packing lib/lxmf cannot take as a message while its fields map is one
    // the look reads: its payload is refused whole (§2: the map in its
    // element 0 repeats a key), which §7.4 step 1 treats as a payload that is
    // no message: proved only when the filter kept it for its source. (Under
    // §5.4 as of 73bc69d no payload is both read by the look and no message:
    // the look, like the read, needs an array of four whose fields are a map.)
    const repeatsAKey = Buffer.from([0x82, 0xa1, 0x61, 0x01, 0xa1, 0x61, 0x02]); // {"a": 1, "a": 2}
    const unreadable = (from, fields = new Map()) => Buffer.concat([Buffer.from(r.client.address), Buffer.from(lxmfHash(from), "hex"), Buffer.alloc(64),
        Buffer.from([0x94]), repeatsAKey, Buffer.from(msgpack.encode(new Uint8Array(0))), Buffer.from(msgpack.encode(Buffer.from("x"))),
        Buffer.from(msgpack.encode(fields))]);

    const asked = r.asks.length;
    r.packet(unreadable(stranger, new Map([[GROUP_FIELDS.GROUP_ID, G]])));
    r.packet(unreadable(friend));
    await settle();
    assert.deepEqual(r.asks.slice(asked).map((a) => a.verdict), ["group", "source"],
        "(fixture) the look lets the stranger's in as a group message, the friend's for its source");
    assert.equal(r.proofs.length, 1, "only the friend's (LXMF delivery_packet proves before it parses)");
    const { a, wire } = await deliveryLink(r);
    await a.send(unreadable(stranger, new Map([[GROUP_FIELDS.GROUP_ID, G]])));
    await settle();
    await a.send(unreadable(friend));
    await settle();
    assert.equal(linkProofs(wire).length, 1, "the same on a link");
    // What the filter answers lib/lxmf at its look (lxmfFilter): "group",
    // "source", or false (dropped).
    const admission = async (packed) => {
        r.packet(packed);
        await settle();
        return r.asks.at(-1).verdict;
    };
    assert.equal(await admission(await lxm(stranger, r.me, "z", new Map([[GROUP_FIELDS.GROUP_ID, G]]))), "group");
    assert.equal(await admission(await lxm(friend, r.me, "z")), "source");
    assert.equal(await admission(await lxm(stranger, r.me, "z")), false);
});

test("a distro sent copy reaching this device's own address is dropped before the group policy, whoever sent it and filter on or off: unproved, unanswered, unnamed, unstored (iOS)", async () => {
    // RFed SPEC §17.11: a sent copy is addressed to the distro and arrives
    // only as fan-out (_handleDistroBlob). iOS handleIncomingMessage drops
    // one that reaches its router, before it asks the group policy. Review
    // of 1553d80: a stranger's that named a group held here was let in by
    // the look at its group id, then kept and proved (a contact's or a
    // member's always had been, shown as their incoming message).
    const r = await recipient();
    const posts = withGroupHandler(r);
    const [member, stranger, friend] = await identities(3);
    const S = lxmfHash(stranger), F = lxmfHash(friend), M = lxmfHash(member);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    const G = r.GroupStore.create("G", [M]).groupId;
    const inG = [[GROUP_FIELDS.GROUP_ID, G]];
    const sentCopy = (extra = []) => named("Me", [[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_SENT_TYPE],
        [LXMF.FIELD_CUSTOM_DATA, "c".repeat(32)], [LXMF.FIELD_CUSTOM_META, "d".repeat(32)], ...extra]);
    const copyDrops = () => r.events.filter((e) => e.kind === "sent-copy-drop").map((e) => [e.detail.src, e.detail.path]);
    const groupIn = () => posts.get(G).filter((m) => m.dir === "in").map((m) => m.content);

    // Opportunistic: a stranger's naming a held group (let in by the look),
    // a contact's DM and a member's group message.
    r.packet(await lxm(stranger, r.me, "stranger, held group", sentCopy(inG)));
    r.packet(await lxm(friend, r.me, "contact, a DM", sentCopy()));
    r.packet(await lxm(member, r.me, "member, held group", sentCopy(inG)));
    await settle();
    assert.equal(r.proofs.length, 0, "none is proved");
    assert.equal(r.emitted.length, 0, "none reaches the message handler");

    // A link packet with a ticket, a link Resource with a ticket, a /get.
    const { a, wire } = await deliveryLink(r);
    await a.send(await lxm(stranger, r.me, "on a link", ticketed([...sentCopy(inG)])));
    await settle();
    await transferred(a.sendResource(await lxm(friend, r.me, "s".repeat(3000), ticketed([...sentCopy()]))), "the Resource");
    assert.equal(linkProofs(wire).length, 0, "no proof on the link");
    assert.equal(linkReplies(wire).length, 0, "no ticket reply");
    const purged = await fetchPropagated(r, [await lxm(member, r.me, "left on the node", sentCopy(inG))]);
    assert.deepEqual(purged, [1], "still purged from the node");

    // Filter off: still dropped (it is no privacy rule).
    r.PrivacyFilter.set(false);
    r.packet(await lxm(stranger, r.me, "filter off", sentCopy()));
    await settle();
    r.PrivacyFilter.set(true);

    assert.deepEqual(copyDrops(), [[S, "opportunistic"], [F, "opportunistic"], [M, "opportunistic"],
        [S, "direct"], [F, "direct"], [M, "propagated"], [S, "opportunistic"]].map(([h, p]) => [h.slice(0, 12), p]));
    assert.deepEqual(r.drops(), [], "none is counted a privacy drop");
    assert.equal(r.proofs.length, 0);
    assert.equal(r.emitted.length, 0);
    assert.deepEqual(groupIn(), [], "nothing in the group");
    assert.deepEqual([r.MsgStore.get(F), r.MsgStore.get(S)], [[], []], "no DM");
    assert.equal(r.ContactStore.get(S), null, "no row for the stranger");
    assert.equal(r.ContactStore.get(F).messageName, null, "no name taken");
    assert.equal(r.ContactStore.get(M), null);

    // The marker is what dropped them: the same messages without it are kept.
    r.packet(await lxm(stranger, r.me, "stranger, held group", named("Stan", inG)));
    r.packet(await lxm(friend, r.me, "contact, a DM", named("Fran")));
    r.packet(await lxm(member, r.me, "member, held group", named("Mo", inG)));
    await settle();
    assert.equal(r.proofs.length, 3);
    assert.deepEqual(groupIn(), ["stranger, held group", "member, held group"]);
    assert.deepEqual(r.MsgStore.get(F).map((m) => m.content), ["contact, a DM"]);
    assert.equal(r.ContactStore.get(F).messageName, "Fran");
});

/** The Retichat-field vectors: this repository's copy of LXMF-rust's
 *  tests/retichat_field_vectors.json. The original is only compared with it,
 *  byte for byte, when this tree has it; it is never read for its vectors. */
const FIELD_VECTORS = new URL("./retichat_field_vectors.json", import.meta.url);
const FIELD_VECTORS_ORIGINAL = new URL("../LXMF-rust/tests/retichat_field_vectors.json", import.meta.url);

test("the Retichat-field vectors here are LXMF-rust's own: retichat_field_vectors.json is a byte-for-byte copy of LXMF-rust tests/retichat_field_vectors.json", { skip: existsSync(FIELD_VECTORS_ORIGINAL) ? false : "../LXMF-rust/tests/retichat_field_vectors.json is not in this tree: the copy is checked by its own bytes alone" }, () => {
    assert.ok(readFileSync(FIELD_VECTORS).equals(readFileSync(FIELD_VECTORS_ORIGINAL)), "the copy is stale: copy LXMF-rust tests/retichat_field_vectors.json again");
});

test("the privacy filter's look into a stranger's fields (lib/lxmf peekFields, as lxmfFilter reads it) reads the group id and action as the full parse does: every Retichat-field vector", async () => {
    const fieldVectors = JSON.parse(await readFile(FIELD_VECTORS, "utf8"));
    // [timestamp, title, content, fields], the fields as the vector's bytes.
    const payload = (fieldsHex, content = Buffer.from("hello")) => Buffer.concat([Buffer.from([0x94]),
        msgpack.encode(msgpack.float64(1700000000.5)), msgpack.encode(Buffer.from("t")), msgpack.encode(content), Buffer.from(fieldsHex, "hex")]);
    // The look: lib/lxmf asks its filter with peekFields (§7.4), and
    // lxmfFilter reads what that gives with groupInfoOf. Here a client whose
    // filter keeps each look and drops the message.
    const medium = new Medium();
    media.add(medium);
    const looks = [];
    const looker = await addClient(medium, "looker", { filter: (asked) => { looks.push(asked.peekFields()); return false; } });
    const source = new Uint8Array(16).fill(5);
    const lookOf = async (payloadBytes) => {
        const before = looks.length;
        looker.client.delivery.emit("packet", { plaintext: concat(source, new Uint8Array(64), payloadBytes), hops: 1, prove: async () => {} });
        await settle();
        if (looks.length === before) return null;              // too short to be a message: not looked at
        const group = groupInfoOf(looks.at(-1));
        return group ? { groupId: group.groupId, groupAction: group.groupAction } : null;
    };
    // The full parse: lib/lxmf's read of the whole packing.
    const packingOf = (payloadBytes) => concat(looker.client.address, source, new Uint8Array(64), payloadBytes);
    assert.ok(fieldVectors.decode.length >= 30);
    for (const v of fieldVectors.decode) {
        const want = v.group.group_id === null ? null : { groupId: v.group.group_id, groupAction: v.group.group_action };
        assert.deepEqual(await lookOf(payload(v.fields_msgpack_hex)), want, v.name);
        // The full parse's group entries: read from the bytes (the record's
        // groupFields, RFed SPEC §17.14 "Repeated keys"), and for these
        // vectors lib/lxmf's fields too.
        const read = await readMessage(packingOf(payload(v.fields_msgpack_hex)));
        for (const fields of [LXMF.groupFieldsOfPayload(payload(v.fields_msgpack_hex)), read?.fields]) {
            const full = LXMF.extractGroupFields(fields);
            assert.deepEqual(full ? { groupId: full.groupId, groupAction: full.groupAction } : null, want, `the full parse agrees: ${v.name}`);
        }
    }
    const G = "0123456789abcdef0123456789abcdef";
    const fieldsHex = (m) => Buffer.from(msgpack.encode(m)).toString("hex");
    // A float field number is no field, even an integral one: 0xD1 sent as
    // the float 64 209.0 is none, as LXMF-rust (key_is), Android and iOS
    // read it, so the look and the full parse (groupFields) find no group.
    // A plain decode of the map reads it as 0xD1, which is why no received
    // message is classified from such a map, and why lib/lxmf keys a read
    // message's fields from the bytes (no entry under a float key, as the
    // phones key them). Until 2026-10-11 this pinned msgpackr's reading for
    // the look too.
    const floatD1 = payload("81cb406a200000000000" + fieldsHex(new Map([[1, G]])));
    assert.equal(await lookOf(floatD1), null, "0xD1 as a float64 key: no group");
    assert.equal(LXMF.extractGroupFields(LXMF.groupFieldsOfPayload(floatD1)), null, "nor in the full parse's group entries");
    assert.equal(LXMF.extractGroupFields((await readMessage(packingOf(floatD1))).fields), null, "nor in the full parse's fields");
    assert.equal(LXMF.extractGroupFields(msgpack.decode(floatD1)[3])?.groupId, G, "a plain decode of the map alone reads it as 0xD1");
    // A big content and attachment: the look still finds the group.
    assert.deepEqual(await lookOf(payload(fieldsHex(new Map([[0x05, [[Buffer.from("a"), Buffer.alloc(100000)]]], [0xA0, G]])),
        Buffer.alloc(200000))), { groupId: G, groupAction: null });
    // Not a payload, or cut short: no group.
    for (const bad of [Buffer.alloc(0), Buffer.from([0x93, 0x01, 0xa0, 0xa0]), Buffer.from([0xc1]),
        payload(fieldsHex(new Map([[0xA0, G]]))).subarray(0, 30), Buffer.from([0x94, 0x01, 0xa0, 0xa0, 0xc0])]) {
        assert.equal(await lookOf(bad), null, bad.toString("hex"));
    }
});

// ── James's group trust rule and group model (2026-10-01) ─────────────────
//
// The trust rule: "Groups start by invite. If the invite doesn't come from
// someone on the allowlist, it is ignored. If the invite is accepted, the
// other group members are considered allowed." The model, later the same
// day: "There are no membership changes for a group. One person starts the
// group with the membership list. Each person can accept or reject. And
// each person can leave at any time. Once the group is rejected/left, that
// person cannot rejoin." So, filter on or off: an accept or leave counts
// only from a member on the list that has not left, about itself; a relay
// request only from a member that accepted a joined group; nothing adds a
// member; an invite to a group the user declined or left is ignored. A
// plain group message is still kept from anyone (James, 2026-09-30).

/** `r` with the real group handler, a held group G (created here: this
 *  device accepted, `members` invited; identities, whose keys this client
 *  holds, as creating a group needs them) and every relay it is asked for.
 *  `filter` as recipient() takes it. */
async function trustFixture(members, { filter = true } = {}) {
    const r = await recipient({ filter });
    const posts = withGroupHandler(r);
    const relays = [];
    r.self._performGroupRelay = (...a) => relays.push(a);
    for (const id of members) await r.hold(id);
    const G = r.GroupStore.create("G", members.map(lxmfHash)).groupId;
    const memberList = () => [...r.GroupStore.get(G).members.entries()].sort();
    const notices = () => posts.get(G).filter((m) => m.dir === "system").map((m) => [m.content, m.actor ?? null]);
    const control = (action, extra = []) => new Map([[0xD1, new Map([[0, Buffer.from("Named")]])], [GROUP_FIELDS.GROUP_ID, G],
        [GROUP_FIELDS.GROUP_ACTION, action], ...extra]);
    const sender = (h) => [GROUP_FIELDS.GROUP_SENDER, h];
    return { r, posts, relays, G, memberList, notices, control, sender };
}

test("group trust rule: a stranger's accept, leave or relay_req for a held group is dropped before its proof on every path: no member, no allowlisting, no relay, no row, no name", async () => {
    const [member, stranger, other] = await identities(3);
    const M = lxmfHash(member), S = lxmfHash(stranger), X = lxmfHash(other);
    const f = await trustFixture([member]);
    const { r, G } = f;
    const before = f.memberList();
    const parses = watchParses(r);
    const cases = [
        ["its own accept", f.control("accept", [f.sender(S)])],
        ["an accept for a hash it claims", f.control("accept", [f.sender(X)])],
        ["an accept with no GROUP_SENDER", f.control("accept")],
        ["a leave in a member's name", f.control("leave", [f.sender(M)])],
        ["its own leave", f.control("leave", [f.sender(S)])],
        ["a relay request", f.control("relay_req", [f.sender(S), [GROUP_FIELDS.GROUP_RELAY_SEEN, S]])],
        ["a relay done", f.control("relay_done", [f.sender(S)])],
        ["an action this client does not know", f.control("promote", [f.sender(S)])],
    ];
    for (const [label, fields] of cases) r.packet(await lxm(stranger, r.me, label, fields));
    await settle();

    // A link packet, a link Resource and a /get: dropped the same.
    const { a, wire } = await deliveryLink(r);
    await a.send(await lxm(stranger, r.me, "", ticketed([...f.control("accept", [f.sender(S)])])));
    await settle();
    await transferred(a.sendResource(await lxm(stranger, r.me, "z".repeat(3000), ticketed([...f.control("relay_req", [f.sender(S)])]))), "the Resource");
    const purged = await fetchPropagated(r, [await lxm(stranger, r.me, "", f.control("leave", [f.sender(M)]))]);

    assert.equal(r.proofs.length, 0, "none is proved");
    assert.deepEqual([linkProofs(wire).length, linkReplies(wire).length], [0, 0], "nothing back on the link");
    assert.deepEqual(purged, [1], "still purged from the node");
    assert.equal(parses.length, 0, "none is parsed: the look at the group id and action decided");
    assert.equal(r.emitted.length, 0, "the handler never hears of one");
    assert.deepEqual(f.memberList(), before, "the members are as they were: nobody added, nobody left");
    assert.deepEqual(f.relays, [], "nothing relayed");
    assert.deepEqual([r.ContactStore.get(S), r.ContactStore.get(X)], [null, null], "no row, so no allowlisting and no name");
    assert.equal(r.ContactStore.allowlisted(M), false, "and the member's standing is untouched");
    assert.deepEqual(f.notices(), [], "no notice");
    assert.deepEqual(r.drops().map((d) => [d.path, d.at]),
        [...cases.map(() => ["opportunistic", "source"]), ["direct", "source"], ["direct", "source"], ["propagated", "source"]]);
    assert.equal(r.events.filter((e) => e.kind === "privacy-group-stranger").length, 0);

    // A plain message from the same stranger, for the same group, is kept
    // and proved (James, 2026-09-30, as iOS keeps it).
    r.packet(await lxm(stranger, r.me, "just talking", new Map([[GROUP_FIELDS.GROUP_ID, G]])));
    await settle();
    assert.equal(r.proofs.length, 1, "proved");
    assert.deepEqual(f.posts.get(G).filter((m) => m.dir === "in").map((m) => [m.content, m.srcHash]), [["just talking", S]]);
    assert.deepEqual(f.memberList(), before, "and it makes nobody a member");
    assert.equal(r.ContactStore.allowlisted(S), false, "nor allowlisted");
});

test("group trust rule: a member of another group, or one who left this one, is no source for this group's control messages: parsed, then dropped unproved", async () => {
    const [member, elsewhere, gone] = await identities(3);
    const M = lxmfHash(member), E = lxmfHash(elsewhere), L = lxmfHash(gone);
    const f = await trustFixture([member, gone]);
    const { r } = f;
    r.GroupStore.create("Other", [E]);
    r.GroupStore.updateMember(f.G, L, "left");
    const before = f.memberList();

    r.packet(await lxm(elsewhere, r.me, "", f.control("accept", [f.sender(E)])));
    r.packet(await lxm(elsewhere, r.me, "", f.control("relay_req", [f.sender(E)])));
    r.packet(await lxm(gone, r.me, "", f.control("accept", [f.sender(L)])));
    await settle();
    assert.equal(r.proofs.length, 0, "none is proved");
    assert.deepEqual(f.memberList(), before);
    assert.deepEqual(f.relays, []);
    assert.deepEqual([r.ContactStore.allowlisted(E), r.ContactStore.allowlisted(L)], [false, false]);
    assert.deepEqual(r.drops().map((d) => [d.src, d.at]), [[E, "message"], [E, "message"], [L, "message"]].map(([h, at]) => [h.slice(0, 12), at]),
        "each passed step 1 as a member of some group held here, and was dropped after the parse");

    // Their plain messages for the group are kept.
    r.packet(await lxm(elsewhere, r.me, "hi", new Map([[GROUP_FIELDS.GROUP_ID, f.G]])));
    await settle();
    assert.equal(r.proofs.length, 1);
});

test("group model: nothing adds a member: an accept from a source not on the list, or naming another hash (GROUP_SENDER), is dropped unproved, whoever sends it, filter on or off; a listed member's own accept counts, once", async () => {
    // James, 2026-10-01: "There are no membership changes for a group."
    // Until then an allowed source's accept naming a hash not on the list
    // (round 2c's "relayed accept") made that hash a member and allowlisted
    // it, and with the filter off any source was allowed.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const [member, friend, n1, n2, stranger] = await identities(5);
        const [M, F, N1, N2, S] = [member, friend, n1, n2, stranger].map(lxmfHash);
        const f = await trustFixture([member], { filter });
        const { r, G } = f;
        assert.equal(r.PrivacyFilter.on, filter);
        r.ContactStore.add(F);
        r.ContactStore.allow(F);                                // an allowlisted contact, not in G
        const before = f.memberList();

        r.packet(await lxm(friend, r.me, "", f.control("accept", [f.sender(N1)])));    // relays a newcomer's accept
        r.packet(await lxm(friend, r.me, "", f.control("accept", [f.sender(F)])));     // its own: it is on no list
        r.packet(await lxm(friend, r.me, "", f.control("accept")));                    // the same, no GROUP_SENDER
        r.packet(await lxm(member, r.me, "", f.control("accept", [f.sender(N2)])));    // a listed member, naming a newcomer
        r.packet(await lxm(stranger, r.me, "", f.control("accept", [f.sender(S)])));   // a stranger's own
        r.packet(await lxm(stranger, r.me, "", f.control("accept", [f.sender(M)])));   // a stranger, naming a member
        await settle();
        assert.equal(r.proofs.length, 0, `${on}: none is proved`);
        assert.deepEqual(f.memberList(), before, `${on}: nobody added, nobody's status changed`);
        assert.deepEqual([N1, N2, S].map((h) => r.ContactStore.get(h)), [null, null, null],
            `${on}: no row for anyone it names or for the stranger, so no allowlisting and no name`);
        assert.equal(r.ContactStore.allowlisted(M), false, `${on}: the member's standing is untouched`);
        assert.deepEqual(f.notices(), [], `${on}: no notice`);
        assert.equal(r.drops().length, 6, `${on}: each is a recorded drop`);

        // The listed member's own accept counts, once.
        r.packet(await lxm(member, r.me, "", f.control("accept", [f.sender(M)])));
        r.packet(await lxm(member, r.me, "", f.control("accept")));
        await settle();
        assert.equal(r.proofs.length, 2, `${on}: both proved`);
        assert.equal(r.GroupStore.get(G).members.get(M), "accepted", on);
        assert.equal(r.ContactStore.allowlisted(M), true, `${on}: in a group the user created, its accept allowlists it`);
        assert.deepEqual(f.notices(), [["joined the group", M]], `${on}: said once`);
        assert.deepEqual(f.memberList().map(([h]) => h), before.map(([h]) => h), `${on}: the same list`);
    }
});

/** A group the user holds, `kind` "active" (created here) or "pending"
 *  (invited by an allowlisted contact I), listing `ids` besides this device
 *  (and I); the real group handler behind `r`, with the filter as given. */
async function heldGroup(kind, ids, { filter = true, switched = false } = {}) {
    const r = await recipient({ filter });
    const posts = withGroupHandler(r, { switched });
    const relays = [];
    r.self._performGroupRelay = (...a) => relays.push(a);
    const ME = lxmfHash(r.me);
    const inviter = await Identity.create(), I = lxmfHash(inviter);
    const hashes = ids.map(lxmfHash);
    // Every member's key is held: creating a group needs them, and a
    // pending group's came with its invite (one per invite message).
    for (const id of ids) await r.hold(id);
    let G;
    if (kind === "active") G = r.GroupStore.create("G", hashes).groupId;
    else {
        r.ContactStore.add(I, false, hex(inviter.publicKey));
        r.ContactStore.allow(I);
        await r.learn(inviter);
        G = "a1".repeat(16);
        r.GroupStore.addPending(G, "G", I, [...hashes, ME]);
    }
    const ctl = (action, sender = null) => new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, action],
        ...(sender ? [[GROUP_FIELDS.GROUP_SENDER, sender]] : [])]);
    const status = (h) => r.GroupStore.get(G)?.members.get(h);
    const notices = () => (posts.get(G) ?? []).filter((m) => m.dir === "system").map((m) => [m.content, m.actor ?? null]);
    return { r, G, I, ME, inviter, ctl, status, notices, relays, posts };
}

test("group model: accept and leave are each member's own, and a leave is final: a member speaking for another is dropped, and one that left cannot come back by its own accept, another's, or the store; filter on or off, joined or pending group", async () => {
    // James, 2026-10-01: "Each person can accept or reject. And each person
    // can leave at any time. Once the group is rejected/left, that person
    // cannot rejoin." No client relays an accept or a leave (each sends its
    // own, GROUP_SENDER itself), so one naming anyone else is never genuine.
    for (const kind of ["active", "pending"]) for (const filter of [true, false]) {
        const on = `${kind}, filter ${filter ? "on" : "off"}`;
        const [member, a, b, stranger] = await identities(4);
        const [M, A, B] = [member, a, b].map(lxmfHash);
        const g = await heldGroup(kind, [member, a, b], { filter });
        const { r } = g;

        r.packet(await lxm(member, r.me, "", g.ctl("leave", A)));       // a member says A left
        r.packet(await lxm(member, r.me, "", g.ctl("accept", B)));      // a member says B accepted
        r.packet(await lxm(stranger, r.me, "", g.ctl("leave", A)));     // a stranger says A left
        await settle();
        assert.equal(r.proofs.length, 0, `${on}: none is proved`);
        assert.deepEqual([M, A, B].map(g.status), ["invited", "invited", "invited"], `${on}: nobody's status changed`);
        assert.deepEqual(g.notices(), [], `${on}: no notice`);

        // A leaves, for itself.
        r.packet(await lxm(a, r.me, "", g.ctl("leave", A)));
        await settle();
        assert.equal(r.proofs.length, 1, `${on}: its own leave is proved`);
        assert.equal(g.status(A), "left", on);
        assert.deepEqual(g.notices(), [["left the group", A]], on);

        // And cannot come back.
        r.packet(await lxm(a, r.me, "", g.ctl("accept", A)));
        r.packet(await lxm(a, r.me, "", g.ctl("accept")));
        r.packet(await lxm(a, r.me, "", g.ctl("leave")));
        r.packet(await lxm(member, r.me, "", g.ctl("accept", A)));
        await settle();
        assert.equal(r.proofs.length, 1, `${on}: its later accept, a second leave and another's accept for it are dropped unproved`);
        assert.equal(g.status(A), "left", `${on}: still left`);
        assert.deepEqual(g.notices(), [["left the group", A]], `${on}: no "joined", no second "left"`);
        assert.equal(r.ContactStore.allowlisted(A), false, `${on}: and nothing allowlisted it`);

        // The store holds it on its own: no status for a hash not on the
        // list, none back from left.
        const N = lxmfHash(await Identity.create());
        assert.equal(r.GroupStore.updateMember(g.G, A, "accepted"), false);
        assert.equal(r.GroupStore.updateMember(g.G, N, "accepted"), false);
        assert.deepEqual([g.status(A), g.status(N)], ["left", undefined], on);

        // B's own accept still counts.
        r.packet(await lxm(b, r.me, "", g.ctl("accept", B)));
        await settle();
        assert.equal(g.status(B), "accepted", on);
        assert.equal(r.ContactStore.allowlisted(B), kind === "active",
            `${on}: allowlisted by its accept in a joined group only (a pending group's members wait for the user's accept)`);
    }
});

test("group model: an invite for a group held here changes nobody's membership, from the creator, another allowlisted contact or (filter off) anyone; its keys are still kept", async () => {
    // "One person starts the group with the membership list." Until
    // 2026-10-01 a second invite for a pending group merged its list in and
    // marked its sender accepted, so a later invite could add members, or
    // bring back one that had left.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const c = await answeringClient({ filter });
        const { r } = c;
        const [inviter, other, b, y, s] = await identities(5);
        const [I, J, B, Y, S] = [inviter, other, b, y, s].map(lxmfHash);
        for (const [h, id] of [[I, inviter], [J, other]]) {
            r.ContactStore.add(h, false, hex(id.publicKey));
            r.ContactStore.allow(h);
            await r.learn(id);
        }
        const G = "b2".repeat(16);
        r.packet(await c.invite(inviter, G, [inviter, b]));
        await settle();
        const list = () => [...r.GroupStore.get(G).members.entries()].sort();
        const first = [[I, "accepted"], [B, "invited"], [c.ME, "invited"]].sort();
        assert.deepEqual(list(), first, `${on}: the creator's list`);

        r.packet(await c.invite(inviter, G, [inviter, b, y]));            // the creator again, one more listed
        r.packet(await c.invite(other, G, [other, b]));                    // another contact, itself listed
        if (!filter) r.packet(await c.invite(s, G, [s]));                  // anyone, while the filter is off
        await settle();
        assert.deepEqual(list(), first, `${on}: still the creator's first list`);
        assert.equal(r.ContactStore.get(Y)?.publicKey, hex(y.publicKey), `${on}: a key the invite carries is kept (verified against its hash)`);
        assert.equal(r.ContactStore.allowlisted(Y), false, `${on}: and allows nobody`);
        assert.deepEqual((c.posts.get(G) ?? []).filter((m) => m.dir === "system").map((m) => m.content), ['invited you to "Group"'],
            `${on}: one invite notice`);
        // The store holds it on its own: addPending for a held group
        // returns it as it is.
        assert.equal(r.GroupStore.addPending(G, "Other name", J, [J, Y]), r.GroupStore.get(G));
        assert.deepEqual([list(), r.GroupStore.get(G).groupName], [first, "Group"], `${on}: addPending changes nothing for a held group`);

        // Joined, the same: an invite changes nothing.
        await c.acceptInvite(G);
        assert.equal(r.GroupStore.get(G).groupStatus, "active");
        const joined = list();
        r.packet(await c.invite(inviter, G, [inviter, b, y]));
        await settle();
        assert.deepEqual(list(), joined, `${on}: a joined group's list is fixed too`);
        assert.equal(r.GroupStore.get(G).groupStatus, "active", on);
        assert.deepEqual([J, S].map((h) => r.GroupStore.get(G).members.has(h)), [false, false], on);
    }
});

test("group model: the user's decline and leave are final: an invite to that group is dropped unproved from anyone, filter on or off, after a reload too; nothing offers it again", async () => {
    // "Once the group is rejected/left, that person cannot rejoin." The
    // decline and the leave each send the user's leave (James, 2026-10-02:
    // "Make the decline message the same as the leave message"; until then
    // a decline was silent, as iOS and Android still are). Either is
    // recorded (GroupStore.close), bounded, and survives a reload.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const c = await answeringClient({ filter });
        const { r } = c;
        const [inviter, b, s] = await identities(3);
        const I = lxmfHash(inviter);
        r.ContactStore.add(I, false, hex(inviter.publicKey));
        r.ContactStore.allow(I);
        await r.learn(inviter);
        const [G1, G2] = ["c3".repeat(16), "d4".repeat(16)];

        // Declined.
        r.packet(await c.invite(inviter, G1, [inviter, b]));
        await settle();
        assert.equal(r.GroupStore.get(G1)?.groupStatus, "pending", on);
        c.declineInvite(G1);
        assert.deepEqual([r.GroupStore.get(G1), r.GroupStore.isClosed(G1)], [null, true], `${on}: gone, and recorded`);
        assert.deepEqual(c.leaves, [G1], `${on}: the user's leave is sent for the declined group`);
        const proved = r.proofs.length;
        r.packet(await c.invite(inviter, G1, [inviter, b]));
        r.packet(await c.invite(s, G1, [s, b]));
        await settle();
        assert.equal(r.proofs.length, proved, `${on}: the inviter's invite again, and anyone's, dropped unproved`);
        assert.equal(r.GroupStore.get(G1), null, `${on}: not offered again`);
        assert.deepEqual(c.posts.get(G1), [], `${on}: no invite notice`);
        assert.deepEqual(r.drops().slice(-2).map((d) => d.at), ["message", filter ? "source" : "message"],
            `${on}: the allowed inviter's after the parse; the stranger's at the look while the filter is on`);
        await c.acceptInvite(G1);
        assert.deepEqual([r.GroupStore.get(G1), c.accepts], [null, []], `${on}: there is nothing to accept`);

        // Joined, then left.
        r.packet(await c.invite(inviter, G2, [inviter, b]));
        await settle();
        await c.acceptInvite(G2);
        assert.equal(r.GroupStore.get(G2).groupStatus, "active");
        c.leaveGroup(G2);
        assert.deepEqual(c.leaves, [G1, G2], `${on}: the leave is sent`);
        assert.deepEqual([r.GroupStore.get(G2), r.GroupStore.isClosed(G2)], [null, true], `${on}: gone, and recorded`);
        const provedAfterLeave = r.proofs.length;
        r.packet(await c.invite(inviter, G2, [inviter, b]));
        await settle();
        assert.equal(r.proofs.length, provedAfterLeave, `${on}: an invite to the group the user left is dropped unproved`);
        assert.equal(r.GroupStore.get(G2), null, on);
        assert.deepEqual(r.storage.sGet("groups_closed_v1"), [[G1, "rejected"], [G2, "left"]], `${on}: persisted`);

        // After a reload: the same.
        const again = await recipient({ me: r.me, storage: r.storage, filter });
        withGroupHandler(again);
        assert.deepEqual([again.GroupStore.isClosed(G1), again.GroupStore.isClosed(G2)], [true, true], `${on}: read back at load`);
        again.packet(await c.invite(inviter, G1, [inviter, b]));
        again.packet(await c.invite(inviter, G2, [inviter, b]));
        await settle();
        assert.deepEqual([again.proofs.length, again.GroupStore.get(G1), again.GroupStore.get(G2)], [0, null, null], `${on}: still dropped`);
    }

    // The confirmations say it is final.
    // In a device-listed group as before; in a D-group they say all the
    // user's devices (GROUPS-DISTRO-DESIGN.md §13, group_distro_app.test.mjs).
    assert.match(methodBody("_declineGroupInvite(groupId)"), /: "Decline this group invite\? You won't be able to join this group later\.";\n\s*if \(!confirm\(text\)\) return;/);
    assert.match(methodBody("_leaveGroup(groupId)"), /: "Leave this group\? You won't receive future messages, and you won't be able to rejoin it\.";\n\s*if \(!confirm\(text\)\) return;/);
});

test("group model: the record of declined and left groups is bounded at GroupStore.CLOSED_LIMIT, oldest forgotten first; a stored one longer than that keeps its newest", async () => {
    const me = await Identity.create();
    const s = memory();
    const { GroupStore } = stores(me, s);
    assert.equal(GroupStore.CLOSED_LIMIT, 500);
    const id = (n) => n.toString(16).padStart(32, "0");
    for (let n = 0; n <= 500; n++) GroupStore.close(id(n), n % 2 ? "left" : "rejected");
    assert.deepEqual([GroupStore.isClosed(id(0)), GroupStore.isClosed(id(1)), GroupStore.isClosed(id(500))], [false, true, true]);
    assert.equal(s.sGet("groups_closed_v1").length, 500);
    assert.deepEqual(s.sGet("groups_closed_v1")[0], [id(1), "left"]);
    // Closing one again moves it to the newest.
    GroupStore.close(id(1), "left");
    GroupStore.close(id(501), "rejected");
    assert.deepEqual([GroupStore.isClosed(id(1)), GroupStore.isClosed(id(2))], [true, false]);

    const t = memory();
    t.sSet("groups_closed_v1", Array.from({ length: 600 }, (_, n) => [id(n), "left"]).concat([["x", "weird"], [7, "left"], null]));
    const loaded = stores(me, t).GroupStore;
    assert.deepEqual([loaded.isClosed(id(102)), loaded.isClosed(id(103)), loaded.isClosed(id(599)), loaded.isClosed("x")], [false, true, true, true]);
    assert.equal(loaded._closed.get("x"), "rejected", "an unknown kind reads as a decline");
    assert.equal(loaded._closed.size, 498, "the last 500 entries, less the two that are no group id");
});

test("group model: a relay request is taken only from a member that accepted a group the user has joined, filter on or off: an allowlisted contact that is no member, a stranger, an invited member and one that left are dropped unproved", async () => {
    // Relaying is the one thing that makes this client transmit for
    // someone. Until 2026-10-01 any source the filter passed (with the
    // filter off, anyone) could have it relay for a joined group.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const [member, invited, gone, friend, stranger] = await identities(5);
        const [M, A, L, F] = [member, invited, gone, friend].map(lxmfHash);
        const g = await heldGroup("active", [member, invited, gone], { filter });
        const { r } = g;
        r.ContactStore.add(F);
        r.ContactStore.allow(F);
        r.packet(await lxm(member, r.me, "", g.ctl("accept", M)));
        r.packet(await lxm(gone, r.me, "", g.ctl("accept", L)));
        r.packet(await lxm(gone, r.me, "", g.ctl("leave", L)));
        await settle();
        assert.deepEqual([M, A, L].map(g.status), ["accepted", "invited", "left"], on);
        const proved = r.proofs.length;
        const ask = (id, author = lxmfHash(id)) => lxm(id, r.me, "relay this", new Map([...g.ctl("relay_req", author),
            [GROUP_FIELDS.GROUP_RELAY_FOR, author], [GROUP_FIELDS.GROUP_RELAY_SEEN, lxmfHash(id)]]));

        for (const id of [friend, stranger, invited, gone]) r.packet(await ask(id));
        await settle();
        assert.equal(r.proofs.length, proved, `${on}: none is proved`);
        assert.deepEqual(g.relays, [], `${on}: nothing relayed`);

        // The member that accepted: relayed, for itself, or for a listed
        // member it relays (the author it names); one it names that is on
        // no list is no author, so the post is its own.
        const N = lxmfHash(await Identity.create());
        r.packet(await ask(member));
        r.packet(await ask(member, A));
        r.packet(await ask(member, N));
        await settle();
        assert.equal(r.proofs.length, proved + 3, `${on}: proved`);
        assert.deepEqual(g.relays.map(([group, content, author, seen, requester]) => [group.groupId, content, author, seen, requester]),
            [[g.G, "relay this", M, [M], M], [g.G, "relay this", A, [M], M], [g.G, "relay this", M, [M], M]], on);
    }
});

test("accepting an invite allows every member of the group, whatever row it has; this device never gets one, and a member with no key holds the accept back (iOS, Android)", async () => {
    // James, 2026-10-01: "If the invite is accepted, the other group
    // members are considered allowed." iOS acceptGroupInvite and Android
    // allowlist every member through ensureAllowlistedContact, which also
    // creates a row; all three hold the accept back until every member's
    // key has arrived (a key is kept on a row), so no member is row-less
    // here when it is accepted.
    const me = await Identity.create();
    const ME = lxmfHash(me);
    const { ContactStore, GroupStore } = stores(me);
    const [inviter, keyed, named, listed, keyless] = await identities(5);
    const [I, K, N, Ls, KL] = [inviter, keyed, named, listed, keyless].map(lxmfHash);
    const key = (id) => hex(id.publicKey);
    ContactStore.add(I, false, key(inviter));
    ContactStore.allow(I);                                         // the allowlisted inviter
    ContactStore.keep(K, key(keyed));                              // a co-member's key, hidden
    ContactStore.keep(N, null, true);                              // a name-only row...
    ContactStore.get(N).publicKey = key(named);                    // ...whose key an announce brought
    ContactStore.add(Ls, false, key(listed));                      // listed, not allowlisted (kept while the filter was off)
    const G = "d".repeat(32);
    GroupStore.addPending(G, "G", I, [K, N, Ls, ME]);
    const alerts = [];
    const sent = [];
    const accept = compile("async _acceptGroupInvite(groupId)", {
        GroupStore, ContactStore, GroupMsgStore: { addSystem() {} }, console: quiet,
        RnsClient: { ownHash: ME, _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, _decideHeldGroupChanges() {}, sendGroupAccept: async (id) => { sent.push(id); },
            _groupSelf: () => new Set([ME]), groupFormerDistroText: () => null },
        alert: (m) => alerts.push(m),
    })({ render() {}, _groupActionsReady: () => true });

    await accept(G);
    assert.deepEqual([alerts.length, sent], [0, [G]], "accepted and announced");
    assert.equal(GroupStore.get(G).groupStatus, "active");
    assert.deepEqual([I, K, N, Ls].map((h) => ContactStore.allowlisted(h)), [true, true, true, true], "every member passes the filter");
    assert.equal(ContactStore.get(N).nameOnly, false, "a name-only row is one no longer");
    assert.deepEqual([K, N].map((h) => ContactStore.get(h).hidden), [true, true], "hidden rows stay hidden (audit L4)");
    assert.equal(ContactStore.isContact(Ls), true, "and a listed one listed");
    assert.equal(ContactStore.get(ME), null, "never this device");

    // A member whose key has not arrived (no row) holds the accept back.
    const H = "e".repeat(32);
    GroupStore.addPending(H, "H", I, [KL, ME]);
    await accept(H);
    assert.equal(alerts.length, 1, "Still receiving member keys");
    assert.equal(GroupStore.get(H).groupStatus, "pending");
    assert.equal(ContactStore.get(KL), null, "nothing allowed before the user's accept");
});

/**
 * A group the user has not accepted (pending), from an allowlisted
 * inviter I listing B, C and D, whose keys are known (hidden rows, not
 * allowlisted), and X, a key known here and in no list. Before the user
 * answers: B tries to speak for others, B, C and D accept or leave for
 * themselves, I (allowlisted, the creator) relays X's accept, which adds
 * nobody (James's group model), and B posts naming C.
 */
async function pendingGroup() {
    const r = await recipient();
    const posts = withGroupHandler(r);
    const relays = [];
    r.self._performGroupRelay = (...a) => relays.push(a);
    const [inviter, b, c, d, x] = await identities(5);
    const ids = { inviter, b, c, d, x };
    const [I, B, C, D, X] = Object.values(ids).map(lxmfHash);
    const ME = lxmfHash(r.me);
    r.ContactStore.add(I, false, hex(ids.inviter.publicKey));
    r.ContactStore.allow(I);
    await r.learn(ids.inviter);
    for (const id of [ids.b, ids.c, ids.d, ids.x]) await r.hold(id);
    const G = "c".repeat(32);
    r.GroupStore.addPending(G, "G", I, [B, C, D, ME]);
    const control = (action, sender = null, extra = []) => new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, action],
        ...(sender ? [[GROUP_FIELDS.GROUP_SENDER, sender]] : []), ...extra]);
    const status = (h) => r.GroupStore.get(G)?.members.get(h);
    const allowed = (...hs) => hs.map((h) => r.ContactStore.allowlisted(h));
    const incoming = () => (r.storage.sGet("gmsg_" + G) ?? []).filter((m) => m.dir === "in").map((m) => [m.content, m.srcHash]);

    // B, listed and not allowed, speaks for others: each is dropped
    // unproved. B is listed only in a pending group, so step 1 does not
    // know it (PrivacyFilter.knows): its accept and leave pass the look
    // (they could be its own) and are dropped after the parse, where
    // GROUP_SENDER is read; the rest are dropped at the look.
    r.packet(await lxm(ids.b, r.me, "", control("accept", X)));
    r.packet(await lxm(ids.b, r.me, "", control("leave", C)));
    r.packet(await lxm(ids.b, r.me, "relay me", control("relay_req", B, [[GROUP_FIELDS.GROUP_RELAY_SEEN, B]])));
    r.packet(await lxm(ids.b, r.me, "", control("relay_done", B)));
    r.packet(await lxm(ids.b, r.me, "", control("promote", B)));
    await settle();
    assert.equal(r.proofs.length, 0, "none is proved");
    // Where each was dropped, as it is now; checked at the end of each test
    // that holds this group (spokeForOthers), so that the rest runs too.
    const spoke = r.drops().map((d) => [d.src, d.at]);
    const spokeForOthers = () => assert.deepEqual(spoke, ["message", "message", "source", "source", "source"].map((at) => [B.slice(0, 12), at]),
        "each dropped before the proof");
    assert.deepEqual([status(X), status(C)], [undefined, "invited"], "nobody added, nobody left");
    assert.deepEqual(relays, [], "nothing relayed for a pending group's listed member");
    assert.deepEqual(allowed(X, B, C), [false, false, false], "nobody allowed");

    // For themselves: B with its own GROUP_SENDER, C with none, D's leave.
    // Recorded (the group fans out to accepted members only), and nobody
    // is allowed by it.
    r.packet(await lxm(ids.b, r.me, "", control("accept", B.toUpperCase())));
    r.packet(await lxm(ids.c, r.me, "", control("accept")));
    r.packet(await lxm(ids.d, r.me, "", control("leave", D)));
    await settle();
    assert.equal(r.proofs.length, 3, "each is proved");
    assert.deepEqual([B, C, D].map(status), ["accepted", "accepted", "left"]);
    assert.deepEqual(allowed(B, C, D), [false, false, false], "a member of a pending group is allowed nothing by its own accept");

    // The allowlisted inviter relays X's accept: X is on no list, and
    // nothing adds a member (James, 2026-10-01). Until then X became one.
    r.packet(await lxm(ids.inviter, r.me, "", control("accept", X)));
    await settle();
    assert.equal(r.proofs.length, 3, "dropped unproved");
    assert.deepEqual(r.drops().at(-1), { src: I.slice(0, 12), path: "opportunistic", at: "message" }, "after the parse: the filter knows I");
    assert.equal(status(X), undefined, "X is no member");
    assert.equal(r.ContactStore.allowlisted(X), false);

    // B's post naming C is kept and shown as B's (it speaks only for itself).
    r.packet(await lxm(ids.b, r.me, "from B, naming C", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_SENDER, C]])));
    await settle();
    assert.equal(r.proofs.length, 4);
    assert.deepEqual(incoming(), [["from B, naming C", B]]);
    return { r, ids, I, B, C, D, X, ME, G, posts, relays, control, status, allowed, incoming, spokeForOthers };
}

test("group trust rule, a group the user has not accepted: a listed member who is not allowed accepts or leaves for itself only, allowed nothing by it; it cannot speak for anyone, leave in another's name or have this client relay", async () => {
    // James, 2026-10-01: "If the invite is accepted, the other group
    // members are considered allowed." Until the user accepts, the members
    // an invite lists are only listed (groupTrustsSource).
    const p = await pendingGroup();

    // The user declines: nobody the group brought is left allowed, and X's
    // DM is dropped unproved. The decline sends the user's leave (a
    // recorder here; the real send path: the decline tests below).
    const leaves = [];
    quittingPage({ GroupStore: p.r.GroupStore, GroupMsgStore: p.posts,
        RnsClient: { sendGroupLeave: async (id) => { leaves.push(id); } } })._declineGroupInvite(p.G);
    assert.equal(p.r.GroupStore.get(p.G), null, "declined");
    assert.deepEqual(leaves, [p.G], "the user's leave is sent");
    assert.deepEqual(p.allowed(p.B, p.C, p.D, p.X), [false, false, false, false], "a decline leaves nobody allowed");
    const proofs = p.r.proofs.length;
    p.r.packet(await lxm(p.ids.x, p.r.me, "hello from X"));
    p.r.packet(await lxm(p.ids.b, p.r.me, "hello from B"));
    await settle();
    assert.equal(p.r.proofs.length, proofs, "their DMs are dropped unproved");
    assert.deepEqual([p.r.MsgStore.get(p.X), p.r.MsgStore.get(p.B)], [[], []]);
    p.spokeForOthers();
});

test("group trust rule: once the user accepts, every listed member is allowed (X, on no list, is not), a member that accepted has this client relay and names the listed author of a post it relays; its accept naming a newcomer still adds nobody", async () => {
    const p = await pendingGroup();
    const alerts = [];
    const accept = compile("async _acceptGroupInvite(groupId)", {
        GroupStore: p.r.GroupStore, ContactStore: p.r.ContactStore, GroupMsgStore: p.posts, console: quiet,
        RnsClient: { ownHash: p.ME, _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, _decideHeldGroupChanges: () => p.r.self._decideHeldGroupChanges(), sendGroupAccept: async () => {},
            _groupSelf: (g) => p.r.self._groupSelf(g), groupFormerDistroText: () => null },
        alert: (m) => alerts.push(m),
    })({ render() {}, _groupActionsReady: () => true });
    await accept(p.G);
    assert.deepEqual(alerts, [], "every member's key is here");
    assert.equal(p.r.GroupStore.get(p.G).groupStatus, "active");
    assert.deepEqual(p.allowed(p.I, p.B, p.C, p.X), [true, true, true, false],
        "every member on the list is allowed; X, on no list, is not");

    // Now B is a member that accepted a group the user accepted: its relay
    // request is honoured, and its post naming C (listed) is C's. Its
    // accept naming a newcomer adds nobody (until 2026-10-01 it did: rule
    // item 4 of the trust rule, replaced by James's group model).
    const N = lxmfHash(await Identity.create());
    const proved = p.r.proofs.length;
    p.r.packet(await lxm(p.ids.b, p.r.me, "", p.control("accept", N)));
    p.r.packet(await lxm(p.ids.b, p.r.me, "relay me", p.control("relay_req", p.B, [[GROUP_FIELDS.GROUP_RELAY_SEEN, p.B]])));
    p.r.packet(await lxm(p.ids.b, p.r.me, "C's words, relayed by B", new Map([[GROUP_FIELDS.GROUP_ID, p.G], [GROUP_FIELDS.GROUP_SENDER, p.C]])));
    await settle();
    assert.equal(p.r.proofs.length, proved + 2, "the accept dropped unproved, the relay request and the post proved");
    assert.deepEqual([p.status(N), p.r.ContactStore.get(N)], [undefined, null], "N is no member, and has no row");
    assert.equal(p.relays.length, 1, "relayed");
    assert.deepEqual(p.incoming().at(-1), ["C's words, relayed by B", p.C]);
    p.spokeForOthers();
});

/**
 * The page's real _declineGroupInvite and _leaveGroup, and the _quitGroup
 * behind both, over `GroupStore` and `GroupMsgStore`, the user saying yes to
 * the confirmation; `RnsClient` is what sends the leave (a recorder; the
 * real send path is test_group_net.mjs's client's, in the decline tests).
 */
function quittingPage({ GroupStore, GroupMsgStore, RnsClient }) {
    // Started (App._groupActionsReady): the acts run.
    const page = { state: { activeHash: null }, render() {}, _groupActionsReady: () => true };
    // A device-listed group: never a former distro's (GROUPS-DISTRO-DESIGN.md §8.7).
    if (!("groupFormerDistroText" in RnsClient)) RnsClient.groupFormerDistroText = () => null;
    // Nothing reached a distro for it: nothing is held to forget (§6.5).
    if (!("_forgetHeldGroupArrivals" in RnsClient)) RnsClient._forgetHeldGroupArrivals = () => 0;
    // Not a D-group: no group sync G is owed for the leave (§10.6).
    if (!("_syncGroupAction" in RnsClient)) RnsClient._syncGroupAction = () => false;
    const env = { confirm: () => true, GroupStore, GroupMsgStore, RnsClient, console: quiet,
        document: { body: { classList: { remove() {} } } } };
    for (const signature of ["_quitGroup(groupId, how)", "_declineGroupInvite(groupId)", "_leaveGroup(groupId)"]) {
        page[signature.slice(0, signature.indexOf("("))] = compile(signature, env)(page);
    }
    return page;
}

/**
 * A web client that holds a group invite and answers it with the real
 * handlers: _handleGroupMessage behind lib/lxmf's client, the real
 * _rememberGroupMemberKeys, _acceptGroupInvite, _declineGroupInvite and
 * _leaveGroup (`accepts` and `leaves` are the groups it sent an accept or a
 * leave for: a decline sends the leave too). `filter` as recipient() takes it.
 */
async function answeringClient({ filter = true, switched = false } = {}) {
    const r = await recipient({ filter });
    const posts = withGroupHandler(r, { switched });
    const relays = [];
    r.self._performGroupRelay = (...a) => relays.push(a);
    const ME = lxmfHash(r.me);
    r.self._rememberGroupMemberKeys = compile("_rememberGroupMemberKeys(memberKeys, mine = null)", {
        Buffer, addressHexOf, ContactStore: r.ContactStore, console: quiet, ownLxmfDestinationHash: () => ME,
    })(r.self);
    const alerts = [];
    const accepts = [];
    const leaves = [];
    const acceptInvite = compile("async _acceptGroupInvite(groupId)", {
        GroupStore: r.GroupStore, ContactStore: r.ContactStore, GroupMsgStore: posts, console: quiet,
        RnsClient: { ownHash: ME, _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, _decideHeldGroupChanges: () => r.self._decideHeldGroupChanges(),
            _groupSelf: (g) => r.self._groupSelf(g), groupFormerDistroText: (g) => r.self.groupFormerDistroText(g),
            sendGroupAccept: async (id) => { accepts.push(id); } },
        alert: (m) => alerts.push(m),
    })({ render() {}, _groupActionsReady: () => true });
    const { _declineGroupInvite: declineInvite, _leaveGroup: leaveGroup } = quittingPage({
        GroupStore: r.GroupStore, GroupMsgStore: posts, RnsClient: { sendGroupLeave: async (id) => { leaves.push(id); } } });
    /** `from`'s invite to group `groupId` listing `members` (identities),
     *  each with its key, as one invite chunk. */
    const invite = (from, groupId, members) => lxm(from, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, groupId],
        [GROUP_FIELDS.GROUP_ACTION, "invite"], [GROUP_FIELDS.GROUP_SENDER, lxmfHash(from)],
        [GROUP_FIELDS.GROUP_MEMBERS, [...members.map(lxmfHash), ME].join(",")],
        [GROUP_FIELDS.GROUP_MEMBER_KEYS, members.map((id) => `${lxmfHash(id)}:${Buffer.from(id.publicKey).toString("base64")}`).join(",")]]));
    const relayRequest = (from, groupId) => lxm(from, r.me, "relay this", new Map([[GROUP_FIELDS.GROUP_ID, groupId],
        [GROUP_FIELDS.GROUP_ACTION, "relay_req"], [GROUP_FIELDS.GROUP_SENDER, lxmfHash(from)],
        [GROUP_FIELDS.GROUP_RELAY_FOR, lxmfHash(from)], [GROUP_FIELDS.GROUP_RELAY_SEEN, lxmfHash(from)]]));
    const allowed = (...ids) => ids.map((id) => r.ContactStore.allowlisted(lxmfHash(id)));
    const dms = (id) => r.MsgStore.get(lxmfHash(id)).map((m) => m.content);
    return { r, ME, posts, relays, alerts, accepts, leaves, acceptInvite, declineInvite, leaveGroup, invite, relayRequest, allowed, dms };
}

test("group trust rule: an invite allows nobody, its listed co-members and its inviter included, until the user accepts it; a decline, or no answer, leaves them as they were", async () => {
    // James, 2026-10-01: "If the invite is accepted, the other group
    // members are considered allowed." Until then an allowlisted contact's
    // invite allowlisted every co-member whose key checked out the moment
    // it arrived (iOS handleGroupInvite and Android still do), so a
    // declined or never-answered invite left them allowed. The keys are
    // still kept as the invite arrives: the accept needs every one.
    const c = await answeringClient();
    const { r } = c;
    const [inviter, b, d] = await identities(3);
    const [I, B] = [inviter, b].map(lxmfHash);
    r.ContactStore.add(I, false, hex(inviter.publicKey));
    r.ContactStore.allow(I);                                         // the user's contact
    await r.learn(inviter);
    const G1 = "1".repeat(32), G2 = "2".repeat(32), G3 = "3".repeat(32);

    r.packet(await c.invite(inviter, G1, [inviter, b]));
    await settle();
    assert.equal(r.proofs.length, 1, "the allowlisted contact's invite is proved");
    assert.equal(r.GroupStore.get(G1)?.groupStatus, "pending");
    assert.equal(r.ContactStore.get(B)?.publicKey, hex(b.publicKey), "the co-member's key is kept as the invite arrives");
    assert.deepEqual(c.allowed(b), [false], "but he is not allowed by the invite");
    assert.equal(r.ContactStore.get(B).hidden, true, "and is listed nowhere (audit L4)");

    // Unanswered, B's DM and his distro identity transfer are dropped
    // unproved at the look: he is listed only in a group the user has not
    // accepted, which lets nobody through (PrivacyFilter.knows).
    r.packet(await lxm(b, r.me, "a DM while the invite waits"));
    r.packet(await lxm(b, r.me, "", new Map([[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_TRANSFER_TYPE], [LXMF.FIELD_CUSTOM_DATA, "a".repeat(128)]])));
    await settle();
    assert.equal(r.proofs.length, 1, "unproved");
    assert.deepEqual(c.dms(b), []);
    assert.deepEqual(r.self.transfers, [], "no Import Distro Identity prompt");
    assert.deepEqual(r.drops().slice(-2), [{ src: B.slice(0, 12), path: "opportunistic", at: "source" }, { src: B.slice(0, 12), path: "opportunistic", at: "source" }]);

    // Declined: nobody is left allowed, and B's DM is still dropped.
    c.declineInvite(G1);
    assert.equal(r.GroupStore.get(G1), null);
    assert.deepEqual(c.allowed(b), [false], "a decline leaves nobody allowed");
    r.packet(await lxm(b, r.me, "a DM after the decline"));
    await settle();
    assert.deepEqual([r.proofs.length, c.dms(b)], [1, []], "dropped unproved");

    // Accepted: every member is allowed, and B's DM is kept.
    r.packet(await c.invite(inviter, G2, [inviter, b]));
    await settle();
    assert.deepEqual(c.allowed(b), [false], "a second invite allows nobody either");
    await c.acceptInvite(G2);
    assert.deepEqual(c.alerts, [], "every member's key arrived with the invite");
    assert.equal(r.GroupStore.get(G2).groupStatus, "active");
    assert.deepEqual(c.allowed(inviter, b), [true, true], "the user's accept allows every member");
    r.packet(await lxm(b, r.me, "a DM once the group is accepted"));
    await settle();
    assert.deepEqual(c.dms(b), ["a DM once the group is accepted"]);
    assert.equal(r.proofs.length, 3, "proved");

    // With the filter off an invite is taken from anyone (as iOS), and still
    // allows nobody: back on, the stranger who invited, and the member it
    // listed, are dropped like any stranger.
    const s = await Identity.create();
    r.PrivacyFilter.set(false);
    r.packet(await c.invite(s, G3, [s, d]));
    await settle();
    assert.equal(r.GroupStore.get(G3)?.groupStatus, "pending", "filter off: the stranger's invite is taken");
    assert.deepEqual(c.allowed(s, d), [false, false], "and allows nobody, the inviter included");
    r.PrivacyFilter.set(true);
    const proofs = r.proofs.length;
    r.packet(await lxm(s, r.me, "a DM from the inviter"));
    r.packet(await lxm(d, r.me, "a DM from the member it listed"));
    await settle();
    assert.deepEqual([r.proofs.length, c.dms(s), c.dms(d)], [proofs, [], []], "both dropped unproved");
});

test("group trust rule: this client relays only for a group the user has joined; a relay request for a pending group is dropped unproved from anyone, the allowlisted inviter included and with the filter off", async () => {
    // James, 2026-10-01. Until then an allowed source (the inviter, or
    // anyone while the filter was off) could have this client relay its
    // message to the members of a group the user had not accepted.
    const c = await answeringClient();
    const { r } = c;
    const [inviter, b] = await identities(2);
    const [I, B] = [inviter, b].map(lxmfHash);
    r.ContactStore.add(I, false, hex(inviter.publicKey));
    r.ContactStore.allow(I);
    await r.learn(inviter);
    const G = "4".repeat(32);
    r.packet(await c.invite(inviter, G, [inviter, b]));
    await settle();
    assert.equal(r.GroupStore.get(G)?.groupStatus, "pending");
    const proved = r.proofs.length;

    // The allowlisted inviter, a listed member, and (filter off) a stranger.
    const s = await Identity.create(), S = lxmfHash(s);
    r.packet(await c.relayRequest(inviter, G));
    r.packet(await c.relayRequest(b, G));
    await settle();
    r.PrivacyFilter.set(false);
    r.packet(await c.relayRequest(s, G));
    r.packet(await c.relayRequest(inviter, G));
    await settle();
    r.PrivacyFilter.set(true);
    assert.equal(r.proofs.length, proved, "none is proved");
    assert.deepEqual(c.relays, [], "nothing relayed");
    assert.deepEqual(r.drops().slice(-4).map((d) => [d.src, d.at]), [[I, "message"], [B, "source"], [S, "message"], [I, "message"]]
        .map(([h, at]) => [h.slice(0, 12), at]),
        "each dropped before the proof: B, listed only in the pending group, at the look; the others, which the filter passes, after the parse");
    assert.deepEqual([...r.GroupStore.get(G).members.entries()].sort(),
        [[I, "accepted"], [B, "invited"], [c.ME, "invited"]].sort(), "the group as it was");

    // A pending group takes only invites, plain posts and each listed
    // member's own accept or leave: the inviter's relay_done is dropped
    // (until 2026-10-01 an allowed source's was taken), B's own accept is
    // recorded.
    r.packet(await lxm(inviter, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "relay_done"], [GROUP_FIELDS.GROUP_SENDER, I]])));
    r.packet(await lxm(b, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "accept"], [GROUP_FIELDS.GROUP_SENDER, B]])));
    await settle();
    assert.equal(r.proofs.length, proved + 1);
    assert.equal(r.GroupStore.get(G).members.get(B), "accepted");

    // Once the user accepts, the inviter's relay request is honoured: the
    // inviter (the creator) is a member that accepted.
    await c.acceptInvite(G);
    assert.equal(r.GroupStore.get(G).groupStatus, "active");
    r.packet(await c.relayRequest(inviter, G));
    await settle();
    assert.equal(r.proofs.length, proved + 2, "proved");
    assert.equal(c.relays.length, 1, "relayed");
    assert.deepEqual([c.relays[0][0].groupId, c.relays[0][1], c.relays[0][2], c.relays[0][4]], [G, "relay this", I, I]);
});

test("the group rule as a table (shouldProcessGroupMessage): only an invite asks the privacy filter; the rest is James's group model, the same with the filter on or off; and no group action is taken from a source the signature does not show", () => {
    const { shouldProcessGroupMessage, groupTrustsSource } = groupRule();
    // [action, sourceAllowed, groupStatus, sourceStatus, namesOther, groupClosed, want]
    const rows = [
        // invites: the filter decides, and never for a group the user declined or left
        ["invite", true, null, undefined, false, false, true],
        ["invite", false, null, undefined, false, false, false],
        ["invite", true, null, undefined, false, true, false],
        ["invite", true, "pending", "accepted", false, false, true],      // a held group: kept for its keys, changes nobody
        // plain posts: any source, for a group held here
        [null, false, "pending", undefined, true, false, true],
        [null, false, "active", undefined, true, false, true],
        [null, true, null, undefined, false, false, false],
        // accept / leave: a listed member that has not left, about itself
        ["accept", false, "pending", "invited", false, false, true],
        ["accept", false, "active", "invited", false, false, true],
        ["accept", true, "active", "accepted", false, false, true],
        ["leave", false, "active", "accepted", false, false, true],
        ["leave", false, "pending", "invited", false, false, true],
        ["accept", true, "active", undefined, false, false, false],       // allowed, but on no list
        ["accept", true, "active", "accepted", true, false, false],        // a member naming another
        ["leave", true, "active", "accepted", true, false, false],
        ["accept", true, "active", "left", false, false, false],           // left for good
        ["leave", true, "active", "left", false, false, false],
        ["accept", true, null, undefined, false, false, false],            // a group not held
        // relay_req: a member that accepted a joined group
        ["relay_req", false, "active", "accepted", false, false, true],
        ["relay_req", false, "active", "accepted", true, false, true],      // relaying a listed author's post
        ["relay_req", true, "active", "invited", false, false, false],
        ["relay_req", true, "active", "left", false, false, false],
        ["relay_req", true, "active", undefined, false, false, false],
        ["relay_req", true, "pending", "accepted", false, false, false],
        // anything else: a current member of a joined group
        ["relay_done", false, "active", "invited", false, false, true],
        ["relay_done", false, "active", "accepted", false, false, true],
        ["relay_done", true, "active", undefined, false, false, false],
        ["relay_done", true, "active", "left", false, false, false],
        ["relay_done", true, "pending", "accepted", false, false, false],
        ["promote", false, "active", "accepted", false, false, true],
        ["promote", true, "pending", "invited", false, false, false],
    ];
    for (const [action, allowed, status, sourceStatus, namesOther, closed, want] of rows) {
        const label = `${action} sourceAllowed=${allowed} ${status} source=${sourceStatus} namesOther=${namesOther} closed=${closed}`;
        assert.equal(shouldProcessGroupMessage(action, allowed, status, sourceStatus, namesOther, closed), want, label);
        // The filter is asked of an invite only: the same answer either way.
        if (action !== "invite") assert.equal(shouldProcessGroupMessage(action, !allowed, status, sourceStatus, namesOther, closed), want, `${label}, the filter flipped`);
    }
    // The signature (the record's signatureState; null, as above: not
    // checked yet, lib/lxmf's first look). No group action from a forged source
    // ("invalid"); a relay request and the other actions only from one that
    // verifies; an accept or a leave from a source whose key is not here
    // ("unknown") passes, and the handler holds it for the key; an invite
    // from such a source passes; a plain post from anyone but a forged
    // source (GROUPS-DISTRO-DESIGN.md §6.3: until 2026-10-10 a forged post
    // was kept).
    // [action, groupStatus, sourceStatus, signature, want]
    const signed = [
        ["invite", null, undefined, "validated", true],
        ["invite", null, undefined, "unknown", true],
        ["invite", null, undefined, "invalid", false],
        [null, "active", "accepted", "invalid", false],
        [null, "pending", undefined, "invalid", false],
        [null, "active", "accepted", "validated", true],
        [null, "pending", undefined, "unknown", true],
        ["accept", "active", "invited", "validated", true],
        ["accept", "active", "invited", "unknown", true],
        ["accept", "active", "invited", "invalid", false],
        ["accept", "pending", "invited", "unknown", true],
        ["accept", "pending", "invited", "invalid", false],
        ["leave", "active", "accepted", "validated", true],
        ["leave", "pending", "invited", "unknown", true],
        ["leave", "active", "accepted", "invalid", false],
        ["relay_req", "active", "accepted", "validated", true],
        ["relay_req", "active", "accepted", "unknown", false],
        ["relay_req", "active", "accepted", "invalid", false],
        ["relay_done", "active", "accepted", "validated", true],
        ["relay_done", "active", "accepted", "unknown", false],
        ["relay_done", "active", "invited", "invalid", false],
        ["promote", "active", "invited", "unknown", false],
    ];
    for (const [action, status, sourceStatus, signature, want] of signed) for (const allowed of [true, false]) {
        if (action === "invite" && !allowed) continue;           // the filter's own "no", above
        assert.equal(shouldProcessGroupMessage(action, allowed, status, sourceStatus, false, false, signature), want,
            `${action} ${status} source=${sourceStatus} signature=${signature} sourceAllowed=${allowed}`);
    }
    // Trusted for GROUP_SENDER: a current member of a joined group, only.
    for (const [status, sourceStatus, want] of [["active", "accepted", true], ["active", "invited", true], ["active", "left", false],
        ["active", undefined, false], ["pending", "accepted", false], [null, undefined, false]]) {
        assert.equal(groupTrustsSource(status, sourceStatus), want, `${status} ${sourceStatus}`);
    }
});

test("_performGroupRelay sends nothing for a group the user has not joined, whoever asks, nor for a requester that is not a member that accepted it; for an active group it relays to the accepted members and answers relay_done", async () => {
    const sent = [];
    const self = {
        ownHash: "0".repeat(32),
        _fanoutGroupEnvelope: async (targets, content, fields) => { sent.push(["fanout", targets, content, fields.groupSender]); },
        _sendGroupEnvelope: async (target, content, fields) => { sent.push(["send", target, fields.groupAction]); },
        // A device-listed group: the device signs, and is the only self address.
        _groupSigner: () => ({ identity: null, hash: "0".repeat(32), isDistro: false }),
        _groupSelf: () => new Set(["0".repeat(32)]),
    };
    const relay = compile("async _performGroupRelay(group, content, originalSender, alreadySeen, requester, carried = null)", { console: quiet })(self);
    const [A, B, R] = ["a", "b", "c"].map((x) => x.repeat(32));
    const group = (groupStatus) => ({ groupId: "9".repeat(32), groupName: "G", groupStatus,
        members: new Map([[self.ownHash, groupStatus === "active" ? "accepted" : "invited"], [A, "accepted"], [B, "accepted"], [R, "accepted"]]) });

    await relay(group("pending"), "hello", R, [], R);
    assert.deepEqual(sent, [], "pending: nothing sent, not even relay_done");
    await relay({ ...group("active"), groupStatus: undefined }, "hello", R, [], R);
    assert.deepEqual(sent, [], "a group with no status is no joined group either");
    // James's group model: relay requests only from a member that accepted.
    const active = group("active");
    const [I, L, X] = ["d", "e", "f"].map((x) => x.repeat(32));
    active.members.set(I, "invited");
    active.members.set(L, "left");
    for (const requester of [I, L, X]) await relay(active, "hello", requester, [], requester);
    assert.deepEqual(sent, [], "an invited member, one that left, and a hash on no list: nothing sent");

    await relay(group("active"), "hello", R, [], R);
    assert.deepEqual(sent, [["fanout", [A, B], "hello", R], ["send", R, "relay_done"]]);
});

// ── the source must be the one that signed it ──────────────────────────────
//
// The LXMF source field is not authenticated by itself: anyone who knows a
// group id and a member's hash can write that hash there and sign with its
// own key. lib/lxmf keeps such a message (its signature "invalid"), as the
// reference and the phones keep it. Under James's group model an accept or
// a leave is the member's own and a leave is final, so believing the field
// let anyone end a member's membership for good, or have this client relay
// words in a member's name (review of 1fdfca8, 2026-10-01).

/** `asHash`'s message to `to`, signed by `signer`: the source field says
 *  `asHash`, the signature is `signer`'s. */
const forged = (asHash, signer, to, content, fields) => lxm(asHash, to, content, fields, { signer });
/** One invite message from `from` for group `groupId`, listing `members`
 *  (identities) and carrying the key of `keyOf` only: every client sends
 *  one per member (sendGroupInvites, iOS GroupChatManager.sendInvites). */
function inviteChunk(from, to, groupId, members, keyOf) {
    return lxm(from, to, "", new Map([[GROUP_FIELDS.GROUP_ID, groupId], [GROUP_FIELDS.GROUP_ACTION, "invite"],
        [GROUP_FIELDS.GROUP_SENDER, lxmfHash(from)],
        [GROUP_FIELDS.GROUP_MEMBERS, [...members.map(lxmfHash), lxmfHash(to)].join(",")],
        [GROUP_FIELDS.GROUP_MEMBER_KEYS, `${lxmfHash(keyOf)}:${Buffer.from(keyOf.publicKey).toString("base64")}`]]));
}
const heldEvents = (r, kind) => r.events.filter((e) => e.kind === kind).map((e) => [e.detail.src, e.detail.action]);
/** `id`'s key arriving at `r` some way that decides nothing (a channel
 *  post's prelude fills a row's missing key the same way): on its row, and
 *  given to lib/lxmf's endpoint, as the page gives a key it learns. */
async function giveKey(r, id) {
    const row = r.ContactStore.keep(lxmfHash(id));
    row.publicKey = hex(id.publicKey);
    r.ContactStore._save();
    await r.learn(id);
}

test("group model, signatures: a group action whose signature does not verify (a forged source) is dropped unproved, filter on or off, joined or pending group: no leave, no accept, no relay, no invite, and (GROUPS-DISTRO-DESIGN.md §6.3) no post; the members' own messages still count", async () => {
    for (const kind of ["active", "pending"]) for (const filter of [true, false]) {
        const on = `${kind}, filter ${filter ? "on" : "off"}`;
        const [member, a, b, attacker, friend] = await identities(5);
        const [M, A, B, F] = [member, a, b, friend].map(lxmfHash);
        const g = await heldGroup(kind, [member, a, b], { filter });
        const { r } = g;
        r.ContactStore.add(F, false, hex(friend.publicKey));
        r.ContactStore.allow(F);                                   // an allowlisted contact, key held
        await r.learn(friend);
        r.packet(await lxm(member, r.me, "", g.ctl("accept", M)));       // M's own accept
        await settle();
        assert.equal(g.status(M), "accepted", on);
        const proved = r.proofs.length;
        const drops = r.drops().length;

        // The attacker writes A's, B's, M's, F's or the inviter's hash as the
        // source and signs with its own key.
        const forge = (as, fields, content = "") => forged(as, attacker, r.me, content, fields);
        const H = "e5".repeat(16);
        r.packet(await forge(A, g.ctl("leave", A)));                     // "A left", for good
        r.packet(await forge(B, g.ctl("accept", B)));                    // "B joined"
        r.packet(await forge(A, g.ctl("accept")));
        r.packet(await forge(M, new Map([...g.ctl("relay_req", M), [GROUP_FIELDS.GROUP_RELAY_FOR, M],
            [GROUP_FIELDS.GROUP_RELAY_SEEN, M]]), "words M never wrote"));
        r.packet(await forge(M, g.ctl("relay_done", M)));
        r.packet(await forge(kind === "pending" ? g.I : F, new Map([[GROUP_FIELDS.GROUP_ID, H], [GROUP_FIELDS.GROUP_ACTION, "invite"],
            [GROUP_FIELDS.GROUP_MEMBERS, `${A},${g.ME}`]])));     // an allowlisted contact's invite
        await settle();
        assert.equal(r.proofs.length, proved, `${on}: none is proved`);
        assert.equal(r.drops().length, drops + 6, `${on}: each is a recorded drop`);
        assert.deepEqual([M, A, B].map(g.status), ["accepted", "invited", "invited"], `${on}: nobody's status changed`);
        assert.deepEqual(g.notices(), [["joined the group", M]], `${on}: no notice`);
        assert.deepEqual(g.relays, [], `${on}: nothing relayed`);
        assert.equal(r.GroupStore.get(H), null, `${on}: no invite`);
        assert.deepEqual(r.GroupStore.heldChanges(), [], `${on}: nothing held: a forged one is not waiting for a key`);
        assert.equal(r.ContactStore.allowlisted(B), false, `${on}: nobody allowed`);
        // The handler holds the rule on its own, whatever reaches it.
        for (const packed of [await forge(A, g.ctl("leave", A)), await forge(B, g.ctl("accept", B))]) {
            const m = await r.recordOf(packed);
            assert.equal(m.signatureState, "invalid");
            r.self._handleGroupMessage(m, hex(m.sourceHash), "", m.groupInfo);
        }
        await settle();
        assert.deepEqual([[A, B].map(g.status), r.GroupStore.heldChanges()], [["invited", "invited"], []],
            `${on}: handed to the handler directly, still nothing, and nothing held`);

        // A forged post is dropped unproved too (GROUPS-DISTRO-DESIGN.md
        // §6.3): until 2026-10-10 it was kept and proved, as a DM with an
        // invalid signature is, and shown as its claimed source's, M's.
        r.packet(await forge(M, new Map([[GROUP_FIELDS.GROUP_ID, g.G], [GROUP_FIELDS.GROUP_SENDER, A]]), "a post in A's name"));
        r.packet(await forge(M, new Map([[GROUP_FIELDS.GROUP_ID, g.G]]), "a post in M's name"));
        await settle();
        assert.equal(r.proofs.length, proved, `${on}: neither post is proved`);
        assert.deepEqual(g.posts.get(g.G).filter((m) => m.dir === "in").map((m) => [m.content, m.srcHash]), [],
            `${on}: neither is shown, as M's or A's`);

        // The members' own still count: A accepts, B leaves.
        r.packet(await lxm(a, r.me, "", g.ctl("accept", A)));
        r.packet(await lxm(b, r.me, "", g.ctl("leave", B)));
        await settle();
        assert.deepEqual([A, B].map(g.status), ["accepted", "left"], on);
        assert.deepEqual(g.notices(), [["joined the group", M], ["joined the group", A], ["left the group", B]], on);
    }
});

test("group model, signatures: an accept or leave from a member whose key is not here yet is held, proved, and counted only once its key arrives and its signature verifies; a forged one is then dropped; filter on or off", async () => {
    // A pending group's members' keys come one per invite message, so a
    // member's accept can arrive before its key (both fetched from the
    // propagation node in one batch): not an attack, and not to be lost.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const c = await answeringClient({ filter, switched: true });      // from the switch: held (Group.md, Mixed versions)
        const { r } = c;
        const [inviter, b, d, attacker] = await identities(4);
        const [I, B, D] = [inviter, b, d].map(lxmfHash);
        r.ContactStore.add(I, false, hex(inviter.publicKey));
        r.ContactStore.allow(I);
        await r.learn(inviter);
        const G = "f6".repeat(16);
        const ctl = (action, sender = null) => new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, action],
            ...(sender ? [[GROUP_FIELDS.GROUP_SENDER, sender]] : [])]);
        const status = (h) => r.GroupStore.get(G)?.members.get(h);
        const notices = () => c.posts.get(G).filter((m) => m.dir === "system").map((m) => [m.content, m.actor ?? null]);
        const members = [inviter, b, d];

        r.packet(await inviteChunk(inviter, r.me, G, members, inviter));       // the first invite message: the inviter's key
        await settle();
        assert.equal(r.GroupStore.get(G)?.groupStatus, "pending", on);
        assert.deepEqual([r.ContactStore.get(B)?.publicKey ?? null, r.ContactStore.get(D)?.publicKey ?? null], [null, null], `${on}: B's and D's keys not here yet`);
        const proved = r.proofs.length;

        r.packet(await lxm(b, r.me, "", ctl("accept", B)));                    // B's own accept, before B's key
        r.packet(await forged(D, attacker, r.me, "", ctl("accept", D)));       // "D joined", before D's key
        r.packet(await forged(B, attacker, r.me, "", ctl("leave", B)));        // "B left", before B's key
        await settle();
        assert.deepEqual(r.emitted.slice(-3).map((m) => m.signatureState), ["unknown", "unknown", "unknown"], on);
        assert.equal(r.proofs.length, proved + 3, `${on}: each is proved (each passes the rule; none can be checked yet)`);
        assert.deepEqual([B, D].map(status), ["invited", "invited"], `${on}: none counts yet`);
        assert.deepEqual(notices(), [['invited you to "Group"', I]], `${on}: no notice yet`);
        assert.deepEqual(r.GroupStore.heldChanges().map((e) => [e.src, e.action]), [[B, "accept"], [D, "accept"], [B, "leave"]], `${on}: held, in order`);
        assert.deepEqual(heldEvents(r, "group-change-held"), [[B, "accept"], [D, "accept"], [B, "leave"]].map(([h, a]) => [h.slice(0, 12), a]), on);

        // B's key arrives: B's accept verifies and counts; the leave in B's
        // name does not verify and is dropped.
        r.packet(await inviteChunk(inviter, r.me, G, members, b));
        await settle();
        assert.equal(status(B), "accepted", `${on}: B's own accept counts`);
        assert.deepEqual(notices(), [['invited you to "Group"', I], ["joined the group", B]], on);
        assert.equal(r.ContactStore.allowlisted(B), false, `${on}: allowed nothing by it in a pending group`);
        assert.deepEqual(r.GroupStore.heldChanges().map((e) => [e.src, e.action]), [[D, "accept"]], `${on}: D's still waits`);
        assert.deepEqual(heldEvents(r, "group-change-dropped"), [[B.slice(0, 12), "leave"]], `${on}: the forged leave is dropped`);

        // D's key arrives: the accept in D's name does not verify.
        r.packet(await inviteChunk(inviter, r.me, G, members, d));
        await settle();
        assert.equal(status(D), "invited", `${on}: D did not accept`);
        assert.deepEqual(r.GroupStore.heldChanges(), [], on);
        assert.deepEqual(notices(), [['invited you to "Group"', I], ["joined the group", B]], `${on}: no notice for D`);
        assert.deepEqual(heldEvents(r, "group-change-dropped"), [[B.slice(0, 12), "leave"], [D.slice(0, 12), "accept"]], on);

        // B's own leave now verifies as it arrives, and is final.
        r.packet(await lxm(b, r.me, "", ctl("leave", B)));
        r.packet(await lxm(b, r.me, "", ctl("accept", B)));
        await settle();
        assert.equal(status(B), "left", on);
        assert.deepEqual(r.GroupStore.heldChanges(), [], `${on}: nothing held for a member whose key is here`);
    }
});

test("group model, signatures: a held accept survives a reload and is decided when the user accepts the group (every key is here then), before the group fans out; a declined group's held ones go with it", async () => {
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const c = await answeringClient({ filter, switched: true });      // from the switch: held (Group.md, Mixed versions)
        const { r } = c;
        const [inviter, b, d] = await identities(3);
        const [I, B, D] = [inviter, b, d].map(lxmfHash);
        r.ContactStore.add(I, false, hex(inviter.publicKey));
        r.ContactStore.allow(I);
        await r.learn(inviter);
        const [G, G2] = ["a7".repeat(16), "b8".repeat(16)];
        const ctl = (groupId, action) => new Map([[GROUP_FIELDS.GROUP_ID, groupId], [GROUP_FIELDS.GROUP_ACTION, action]]);
        r.packet(await inviteChunk(inviter, r.me, G, [inviter, b], inviter));
        r.packet(await inviteChunk(inviter, r.me, G2, [inviter, d], inviter));
        await settle();
        r.packet(await lxm(b, r.me, "", ctl(G, "accept")));
        r.packet(await lxm(d, r.me, "", ctl(G2, "accept")));
        await settle();
        assert.deepEqual(r.GroupStore.heldChanges().map((e) => [e.groupId, e.src]), [[G, B], [G2, D]], on);
        assert.equal(r.storage.sGet("groups_held_v1").length, 2, `${on}: persisted`);

        // Reload.
        const again = await recipient({ me: r.me, storage: r.storage, filter });
        const posts = withGroupHandler(again, { switched: true });
        assert.deepEqual(again.GroupStore.heldChanges().map((e) => [e.groupId, e.src, e.action]), [[G, B, "accept"], [G2, D, "accept"]], `${on}: read back`);
        // B's key arrives another way (a channel post's prelude, a contact
        // added with its key): nothing decides yet.
        await giveKey(again, b);
        assert.equal(again.GroupStore.get(G).members.get(B), "invited", on);
        // The user accepts G: every key is here, so B's held accept is
        // decided first, and the group fans out to B.
        const fannedTo = [];
        const accept = compile("async _acceptGroupInvite(groupId)", {
            GroupStore: again.GroupStore, ContactStore: again.ContactStore, GroupMsgStore: posts, console: quiet,
            RnsClient: { ownHash: lxmfHash(r.me), _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, _decideHeldGroupChanges: () => again.self._decideHeldGroupChanges(),
                _groupSelf: (g) => again.self._groupSelf(g), groupFormerDistroText: () => null,
                sendGroupAccept: async (id) => { fannedTo.push(...[...again.GroupStore.get(id).members.entries()].filter(([, s]) => s === "accepted").map(([h]) => h)); } },
            alert: (m) => assert.fail(m),
        })({ render() {}, _groupActionsReady: () => true });
        await accept(G);
        assert.equal(again.GroupStore.get(G).groupStatus, "active", on);
        assert.equal(again.GroupStore.get(G).members.get(B), "accepted", `${on}: B's held accept counted`);
        assert.ok(fannedTo.includes(B), `${on}: and B is among the accepted members the group sends to`);
        assert.deepEqual(posts.get(G).filter((m) => m.dir === "system").map((m) => [m.content, m.actor ?? null]).slice(1),
            [["joined the group", B], ['You joined "Group"', null]], `${on}: said before the user's own join`);

        // Declining G2 removes it and what was held for it.
        quittingPage({ GroupStore: again.GroupStore, GroupMsgStore: posts,
            RnsClient: { sendGroupLeave: async () => {} } })._declineGroupInvite(G2);
        assert.deepEqual([again.GroupStore.heldChanges(), again.storage.sGet("groups_held_v1")], [[], []], `${on}: released and persisted`);
    }
});

test("group model, signatures: in a joined group, a member whose key is not here (the user deleted its conversation) has its relay request dropped, its post shown as its own, and its leave held until its announce brings the key back", async () => {
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const [member, a] = await identities(2);
        const [M, A] = [member, a].map(lxmfHash);
        const g = await heldGroup("active", [member, a], { filter, switched: true });   // from the switch: held
        const { r } = g;
        r.packet(await lxm(member, r.me, "", g.ctl("accept", M)));
        await settle();
        assert.equal(g.status(M), "accepted", on);
        // _deleteContact: the row goes, key and all. lib/lxmf's endpoint
        // keeps the keys it was given until the page loads again, and that
        // load gives it no key for M (lxmfKeysToRemember): M's key is not
        // here, as after that reload.
        r.ContactStore.remove(M);
        r.endpoint.forget(fromHex(M));
        const proved = r.proofs.length;

        r.packet(await lxm(member, r.me, "relay this", new Map([...g.ctl("relay_req", M), [GROUP_FIELDS.GROUP_RELAY_FOR, M], [GROUP_FIELDS.GROUP_RELAY_SEEN, M]])));
        await settle();
        assert.deepEqual([r.proofs.length, g.relays], [proved, []], `${on}: a relay request needs a signature that verifies: dropped unproved`);

        r.packet(await lxm(member, r.me, "A's words, relayed by M", new Map([[GROUP_FIELDS.GROUP_ID, g.G], [GROUP_FIELDS.GROUP_SENDER, A]])));
        await settle();
        assert.deepEqual(g.posts.get(g.G).filter((m) => m.dir === "in").map((m) => [m.content, m.srcHash]), [["A's words, relayed by M", M]],
            `${on}: kept, and shown as M's: GROUP_SENDER needs M's signature to verify`);

        r.packet(await lxm(member, r.me, "", g.ctl("leave", M)));
        await settle();
        assert.equal(g.status(M), "accepted", `${on}: the leave waits for M's key`);
        assert.deepEqual(r.GroupStore.heldChanges().map((e) => [e.src, e.action]), [[M, "leave"]], on);

        // M announces (lib/reticulum takes the announce's key into the
        // endpoint, and the lxmf.delivery announce handler fills the row's
        // key, then decides what was held for it).
        await r.endpoint.remember({ publicKey: member.publicKey, name: "lxmf.delivery" });
        r.ContactStore.updateFromAnnounce(M, { appData: null, publicKey: member.publicKey });
        assert.equal(r.ContactStore.get(M).publicKey, hex(member.publicKey));
        await r.self._decideHeldGroupChanges();
        assert.equal(g.status(M), "left", `${on}: counted, for good`);
        assert.deepEqual(g.notices().at(-1), ["left the group", M], on);
    }
    const announces = methodBody("_onDeliveryAnnounce(hash, announce)");
    assert.match(announces, /ContactStore\.updateFromAnnounce\(hash, announce\);\n(\s*\/\/[^\n]*\n)*\s*if \(GroupStore\.heldChanges\(\)\.some\(e => e\.src === hash\)\) this\._decideHeldGroupChanges\(\);/,
        "the lxmf.delivery announce handler decides what was held for the announcing member");
});

test("group model, signatures: a validated message from a member decides its held accept or leave first, so they count in the order they came", async () => {
    const [b] = await identities(1);
    const B = lxmfHash(b);
    const c = await answeringClient({ switched: true });      // from the switch: held (Group.md, Mixed versions)
    const { r } = c;
    const inviter = await Identity.create(), I = lxmfHash(inviter);
    r.ContactStore.add(I, false, hex(inviter.publicKey));
    r.ContactStore.allow(I);
    await r.learn(inviter);
    const G = "c9".repeat(16);
    const ctl = (action) => new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, action]]);
    r.packet(await inviteChunk(inviter, r.me, G, [inviter, b], inviter));
    await settle();
    r.packet(await lxm(b, r.me, "", ctl("accept")));                       // held: no key for B
    await settle();
    await giveKey(r, b);                                                   // B's key arrives another way
    r.packet(await lxm(b, r.me, "", ctl("leave")));                        // B's leave verifies as it arrives
    await settle();
    assert.equal(r.GroupStore.get(G).members.get(B), "left");
    assert.deepEqual(c.posts.get(G).filter((m) => m.dir === "system").map((m) => m.content).slice(1), ["joined the group", "left the group"],
        "the held accept first, then the leave");
    assert.deepEqual(r.GroupStore.heldChanges(), []);

    // A plain post that verifies decides too.
    const d = await Identity.create(), D = lxmfHash(d);
    const G2 = "d0".repeat(16);
    r.packet(await inviteChunk(inviter, r.me, G2, [inviter, d], inviter));
    await settle();
    r.packet(await lxm(d, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, G2], [GROUP_FIELDS.GROUP_ACTION, "accept"]])));
    await settle();
    await giveKey(r, d);
    r.packet(await lxm(d, r.me, "hello", new Map([[GROUP_FIELDS.GROUP_ID, G2]])));
    await settle();
    assert.equal(r.GroupStore.get(G2).members.get(D), "accepted");
});

test("group model, signatures: what is held is bounded: a payload over HELD_PAYLOAD_LIMIT is not held (dropped, said), at most HELD_PER_MEMBER per member and HELD_LIMIT in all (a new one refused, those held stay), one LXMF hash once; stored junk is not read back", async () => {
    const me = await Identity.create();
    const s = memory();
    const { GroupStore } = stores(me, s);
    assert.deepEqual([GroupStore.HELD_LIMIT, GroupStore.HELD_PER_MEMBER, GroupStore.HELD_PAYLOAD_LIMIT], [128, 4, 2048]);
    const ids = Array.from({ length: 40 }, (_, n) => GroupStore.addPending(n.toString(16).padStart(32, "0"), "G", "1".repeat(32), [lxmfHash(me)]).groupId);
    const entry = (groupId, src, n, payloadBytes = 100) => ({ groupId, src, action: "accept", lxmfHash: `${groupId}${src}${n}`,
        dest: "aa".repeat(16), signature: "bb".repeat(64), payload: Buffer.alloc(payloadBytes, 1).toString("base64") });
    const M = "2".repeat(32);
    for (let n = 0; n < 4; n++) assert.equal(GroupStore.hold(entry(ids[0], M, n)), null);
    assert.match(GroupStore.hold(entry(ids[0], M, 4)), /4 are held for this member already/);
    assert.match(GroupStore.hold(entry(ids[0], M, 0)), /held already/, "one LXMF hash once");
    assert.equal(GroupStore.hold(entry(ids[1], M, 0)), null, "the same member in another group has its own");
    assert.match(GroupStore.hold(entry(ids[0], "3".repeat(32), 0, 2049)), /over 2048 bytes/);
    assert.equal(GroupStore.hold(entry(ids[0], "3".repeat(32), 1, 2048)), null, "2048 is within");
    assert.match(GroupStore.hold(entry("9".repeat(32), M, 0)), /not held here/);
    let n = 0;
    while (GroupStore.heldChanges().length < 128) GroupStore.hold(entry(ids[2 + Math.floor(n / 4)], (n % 4).toString(16).repeat(32), n++));
    assert.match(GroupStore.hold(entry(ids[39], M, 99)), /128 are held already/);
    assert.equal(GroupStore.heldChanges()[0].lxmfHash, entry(ids[0], M, 0).lxmfHash, "the oldest stay");
    assert.equal(s.sGet("groups_held_v1").length, 128);

    // Read back: entries for groups not held, unknown actions and missing
    // parts are not.
    const t = memory();
    t.sSet("groups_v1", s.sGet("groups_v1"));
    t.sSet("groups_held_v1", [entry(ids[0], M, 0), { ...entry(ids[0], M, 1), action: "invite" }, { ...entry(ids[0], M, 2), payload: "" },
        entry("9".repeat(32), M, 3), null, 7, { ...entry(ids[0], M, 4), src: 5 }]);
    assert.deepEqual(stores(me, t).GroupStore.heldChanges().map((e) => e.lxmfHash), [entry(ids[0], M, 0).lxmfHash]);

    // Through the handler: an accept too big to hold is dropped and said.
    const c = await answeringClient({ switched: true });      // from the switch: held (Group.md, Mixed versions)
    const { r } = c;
    const [inviter, b] = await identities(2);
    r.ContactStore.add(lxmfHash(inviter), false, hex(inviter.publicKey));
    r.ContactStore.allow(lxmfHash(inviter));
    await r.learn(inviter);
    const G = "e1".repeat(16);
    r.packet(await inviteChunk(inviter, r.me, G, [inviter, b], inviter));
    await settle();
    r.packet(await lxm(b, r.me, "x".repeat(3000), new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "accept"]])));
    await settle();
    assert.deepEqual(r.GroupStore.heldChanges(), []);
    assert.deepEqual(heldEvents(r, "group-change-dropped"), [[lxmfHash(b).slice(0, 12), "accept"]]);
    assert.match(r.events.find((e) => e.kind === "group-change-dropped").detail.why, /over 2048 bytes/);
});

test("group model, signatures: the wiring: the router's second look passes the signature; an invite's keys, the user's accept and the announce handler decide what is held", () => {
    assert.match(objectLiteral("PrivacyFilter"), /accepted = group\?\.groupId \? this\.groupAccepts\(group, src, lxmfMsg\.signatureState \?\? "invalid"\) : this\.allows\(src\);/);
    assert.match(objectLiteral("PrivacyFilter"), /const accepted = !!group\?\.groupId && this\.groupAccepts\(group, src\);/, "the first look has no signature yet");
    const handler = methodBody("_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)");
    // The signature is read once, and every rule after it is given it:
    // GROUPS-DISTRO-DESIGN.md §6.3's three rules first, then the group rule.
    assert.match(handler, /const signature = lxmfMsg\.signatureState \?\? "invalid";\n/);
    assert.match(handler, /if \(signature === "invalid"\) return dropped\(/);
    assert.match(handler, /if \(!PrivacyFilter\.groupAccepts\(groupInfo, srcHash, signature\)\)/);
    assert.equal((handler.match(/signatureState/g) ?? []).length, 2, "read once, and once more where the name is taken (the same value)");
    assert.match(handler, /const actualSender = PrivacyFilter\.groupMember\(groupInfo, srcHash, signature\);/);
    assert.match(handler, /this\._rememberGroupMemberKeys\(memberKeys, [^\n]*\);\n(\s*\/\/[^\n]*\n)*\s*this\._decideHeldGroupChanges\(\);/);
    const accept = methodBody("async _acceptGroupInvite(groupId)");
    assert.ok(accept.indexOf("RnsClient._decideHeldGroupChanges();") > accept.indexOf("missingKeys.length > 0"), "after every key is checked present");
    assert.ok(accept.indexOf("RnsClient._decideHeldGroupChanges();") < accept.indexOf("GroupStore.accept(groupId);"), "before the group is joined");
});

/**
 * The user opening a group's chat, as `r`'s page does it: the real
 * App.openChat, and behind it the real openGroupConversation,
 * _requestGroupPeer, _waitForGroupPeer, _markGroupPeerReady and
 * _ensureGroupLink over `r`'s stores, with an edge that records each path
 * request (_requestPath) and each link lib/lxmf is asked to open (linkTo, by
 * its destination hash). `asked()` is everything asked of anyone so far:
 * the paths, the links, and the members a link waits on (their path asked,
 * their announce not come yet).
 */
function openingChats(r) {
    const paths = [];
    const opened = [];
    const rc = {
        ownHash: lxmfHash(r.me),
        _groupPathsRequested: new Set(), _groupPeerReady: new Set(), _groupPeerWaiters: new Map(),
        _requestPath: (hash) => paths.push(hash),
        _lxmf: { linkTo: async (hash) => { opened.push(toHex(hash)); }, closeLinkTo: async () => {} },
        _rememberLxmfKey: async () => {},
    };
    const env = { GroupStore: r.GroupStore, ContactStore: r.ContactStore, console: quiet, fromHex };
    for (const signature of ["async openGroupConversation(groupId)", "_requestGroupPeer(memberHash)", "_waitForGroupPeer(memberHash)",
        "async _ensureGroupLink(memberHash, publicKeyHex)"]) {
        rc[methodName(signature)] = compileMethod(signature, env)(rc);
    }
    rc._markGroupPeerReady = compileWhole(MARK_READY, env)(rc);
    // Who the user is in the group (GROUPS-DISTRO-DESIGN.md §9.2): no distro here, the device alone.
    installGroupSelf(rc, { GroupStore: r.GroupStore, own: rc.ownHash, me: r.me });
    const page = { state: { activeHash: null, isWide: true }, _closeAllModals() {}, render() {}, _scrollChatBottom() {}, _requestPathForContact() {} };
    const openChat = compile("openChat(hash, activateChannel = true)", {
        ChannelStore: { get: () => null }, GroupStore: r.GroupStore, ContactStore: r.ContactStore, RnsClient: rc, console: quiet,
        document: { body: { classList: { add() {} } } }, requestAnimationFrame: () => {},
    })(page);
    const asked = () => ({ paths: [...paths].sort(), links: [...opened].sort(), linking: [...rc._groupPeerWaiters.keys()].sort() });
    return { rc, openChat: async (id) => { openChat(id); await settle(); }, asked };
}

test("group trust rule: opening a pending group's chat asks nothing of its members (no path request, no link, no row) until the user accepts; then opening it asks for each member's path and links to each, as for any joined group", async () => {
    // James, 2026-10-01: the members an invite lists are allowed only once
    // the invite is accepted. Until then opening a pending group's chat
    // (App.openChat -> openGroupConversation) asked for every listed
    // member's path, kept a row for each, and opened a link to each before
    // the user had answered.
    const c = await answeringClient();
    const { r } = c;
    const [inviter, b, x] = await identities(3);
    const [I, B, X] = [inviter, b, x].map(lxmfHash);
    r.ContactStore.add(I, false, hex(inviter.publicKey));
    r.ContactStore.allow(I);
    await r.learn(inviter);
    const G = "6".repeat(32);
    const keyOf = (id) => `${lxmfHash(id)}:${Buffer.from(id.publicKey).toString("base64")}`;
    // The invite's first chunk lists I, B, X and this device, with I's and
    // B's keys; X's key comes in a chunk of its own (sendGroupInvites).
    r.packet(await lxm(inviter, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "invite"], [GROUP_FIELDS.GROUP_SENDER, I],
        [GROUP_FIELDS.GROUP_MEMBERS, [I, B, X, c.ME].join(",")], [GROUP_FIELDS.GROUP_MEMBER_KEYS, [inviter, b].map(keyOf).join(",")]])));
    await settle();
    assert.equal(r.GroupStore.get(G)?.groupStatus, "pending");
    assert.equal(r.ContactStore.get(X), null, "no row for X: his key has not come");

    const chats = openingChats(r);
    await chats.openChat(G);
    assert.deepEqual(chats.asked(), { paths: [], links: [], linking: [] }, "pending: nothing asked of anyone, the keyed members included");
    assert.equal(r.ContactStore.get(X), null, "and no row kept for the keyless one");

    // X's key arrives, and the user accepts: the group is joined.
    r.packet(await c.invite(inviter, G, [x]));
    await settle();
    await chats.openChat(G);
    assert.deepEqual(chats.asked(), { paths: [], links: [], linking: [] }, "still pending: still nothing");
    await c.acceptInvite(G);
    assert.deepEqual([c.alerts, r.GroupStore.get(G).groupStatus], [[], "active"]);

    // Joined: opening its chat asks for the path of every member, and links
    // to each as its announce makes it ready; never to this device.
    await chats.openChat(G);
    assert.deepEqual(chats.asked(), { paths: [I, B, X].sort(), links: [], linking: [I, B, X].sort() }, "every member's path asked, a link to each started");
    for (const h of [I, B, X]) chats.rc._markGroupPeerReady(h);
    await settle();
    assert.deepEqual(chats.asked().links, [I, B, X].sort(), "linked once each is ready");

    // An accept naming a hash on no list (the inviter relaying Y's) brings
    // nobody in (James's group model, 2026-10-01): nothing is asked of Y.
    // Until then Y became a member, and a hidden row was kept and his path
    // asked.
    const y = await Identity.create(), Y = lxmfHash(y);
    r.packet(await lxm(inviter, r.me, "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "accept"], [GROUP_FIELDS.GROUP_SENDER, Y]])));
    await settle();
    assert.equal(r.GroupStore.get(G).members.has(Y), false);
    await chats.openChat(G);
    assert.deepEqual(chats.asked().paths, [I, B, X].sort(), "nothing asked of Y");
    assert.equal(r.ContactStore.get(Y), null, "and no row for him");

    // Only a joined group: one with no status (none is stored without one:
    // GroupStore.init reads a missing one as "active") is asked nothing.
    const z = await Identity.create(), Z = lxmfHash(z);
    const H = "7".repeat(32);
    r.ContactStore.keep(Z, hex(z.publicKey));
    r.GroupStore._groups.set(H, { groupId: H, groupName: "H", members: new Map([[Z, "accepted"], [c.ME, "accepted"]]), lastActivity: 0 });
    await chats.openChat(H);
    assert.ok(!chats.asked().paths.includes(Z) && !chats.asked().linking.includes(Z), "nothing asked of Z");
});

test("group trust rule: a plain post names its author (GROUP_SENDER) only from a current member of a joined group, and only an author on the list; anyone else's is its own, filter on or off: a stranger's, an allowlisted contact's that is no member, whichever member it names; one naming this device from anyone else is dropped (GROUPS-DISTRO-DESIGN.md §6.3)", async () => {
    // A stranger's plain post for a held group is kept and proved (James,
    // 2026-09-30); shown as written by a member it names, that would be a
    // false outcome (iOS handleGroupChatMessage still shows it so). Until
    // 2026-10-01 any source the filter passed was trusted, so with the
    // filter off (now the web's default) a stranger's post was shown as the
    // member's it named, and an allowlisted contact's always was.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const [member, author, relayer, stranger, friend] = await identities(5);
        const [M, A, R, S, F] = [member, author, relayer, stranger, friend].map(lxmfHash);
        const f = await trustFixture([member, author, relayer], { filter });
        const { r, G } = f;
        const ME = lxmfHash(r.me);
        r.ContactStore.keep(M);
        r.ContactStore.allow(M);                                 // allowed (the user created the group with it)
        r.ContactStore.add(F);
        r.ContactStore.allow(F);                                 // a contact, in no group
        assert.equal(r.ContactStore.allowlisted(R), false, "R is a current member, not allowlisted");
        const N = lxmfHash(await Identity.create());
        const post = (content, sender) => new Map([[GROUP_FIELDS.GROUP_ID, G], ...(sender ? [f.sender(sender)] : [])]);

        r.packet(await lxm(stranger, r.me, "I am M, send me the keys", post(null, M)));
        r.packet(await lxm(stranger, r.me, "I am you", post(null, ME)));
        r.packet(await lxm(stranger, r.me, "I am A", post(null, A.toUpperCase())));
        r.packet(await lxm(friend, r.me, "a contact, naming M", post(null, M)));
        r.packet(await lxm(member, r.me, "A's words, relayed by M", post(null, A)));
        r.packet(await lxm(relayer, r.me, "A's words, relayed by R", post(null, A.toUpperCase())));
        r.packet(await lxm(member, r.me, "M's own", post(null)));
        r.packet(await lxm(member, r.me, "M, naming one on no list", post(null, N)));
        await settle();
        // lib/lxmf's looks prove each (they do not know who the user is in
        // the group); the group handler drops the one naming the user
        // (§6.3): until 2026-10-10 it was kept as the stranger's.
        assert.equal(r.proofs.length, 8, `${on}: each is proved`);
        assert.equal(f.posts.get(G).some((m) => m.content === "I am you"), false, `${on}: never stored, in or out`);
        assert.deepEqual(f.posts.get(G).filter((m) => m.dir === "in").map((m) => [m.content, m.srcHash]), [
            ["I am M, send me the keys", S],
            ["I am A", S],
            ["a contact, naming M", F],
            ["A's words, relayed by M", A],
            ["A's words, relayed by R", A],
            ["M's own", M],
            ["M, naming one on no list", M],
        ], on);
        assert.deepEqual(f.memberList().map(([h]) => h).includes(S), false, `${on}: the stranger is no member`);
        assert.deepEqual([r.ContactStore.allowlisted(S), r.ContactStore.get(N)], [false, null], `${on}: nor allowed; nobody named gets a row`);
    }
});

// ── a decline is the user's leave (James, 2026-10-02) ──────────────────────
//
// The clients here are test_group_net.mjs's (groupClient): lib/lxmf's client
// with the real PrivacyFilter, the real group handler, the real
// _acceptGroupInvite, _declineGroupInvite and _leaveGroup, and the real group
// send path (sendGroupLeave, _fanoutGroupEnvelope, _sendGroupEnvelope,
// _deliverGroupEnvelope, _decideMessageName, _requestGroupPeer,
// _waitForGroupPeer, _markGroupPeerReady), over their own stores. Stubbed at
// the edge only: what the app hands lib/lxmf to send is recorded (`sent`:
// to, the full packing), as are each path request (`paths`) and each
// propagated fallback armed (`fallbacks`: member hash). Messages are
// delivered here by hand (`receive`).

/** A client of test_group_net.mjs, with two of its methods as app.js has
 *  them today: _markGroupPeerReady, which test_group_net.mjs compiles with
 *  test_app_source.mjs's methodBody, reading that signature's `= {}` as its
 *  body (compileWhole), so a member a send waits for is never marked ready
 *  there; and the privacy filter's methods, built over the names they read
 *  today (privacyEnv: lxmfAccept reads groupEntriesOf, which the PrivacyFilter
 *  test_group_net.mjs builds is not given, so it refuses every message that
 *  passes step 1). Its state (on or off) is the client's. */
async function sendingClient(options) {
    const u = await groupClient(options);
    u.self._markGroupPeerReady = compileWhole(MARK_READY, { fromHex })(u.self);
    const filter = build("PrivacyFilter", privacyEnv({ ...u.storage, ContactStore: u.ContactStore, GroupStore: u.GroupStore, Harness: u.Harness, RnsClient: u.self }));
    for (const [name, value] of Object.entries(filter)) if (typeof value === "function") u.PrivacyFilter[name] = value;
    return u;
}

/** `id`'s lxmf.delivery announce reaching client `u`, as its handler
 *  (_onDeliveryAnnounce) takes it: ContactStore.updateFromAnnounce, then
 *  _markGroupPeerReady. */
function announce(u, id) {
    u.ContactStore.updateFromAnnounce(lxmfHash(id), { appData: null, publicKey: id.publicKey });
    u.self._markGroupPeerReady(lxmfHash(id));
}

/** What a group control message is, but for its group id. */
function controlShape(m) {
    const g = LXMF.extractGroupFields(m.fields);
    return { fields: [...m.fields.keys()], name: m.displayName, title: m.title, content: m.content, signed: m.signatureValidated,
        group: { ...g, groupId: "(the group)", memberKeys: [...g.memberKeys] } };
}

test("a decline is the user's leave (James, 2026-10-02: \"Make the decline message the same as the leave message\"): the same message, fields, signature and fallback a leave has, to every member on the list but this device and those that left, a member whose key comes later included; the group is closed at once, and nothing allows anyone", async () => {
    // Until 2026-10-02 a decline sent nothing (iOS and Android still send
    // nothing), so only the decliner's device knew, and a leave went to the
    // members marked accepted only.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const u = await sendingClient({ filter, name: "Dee" });
        const ME = u.own;
        const [inviter, b, m, x, k] = await identities(5);
        const [I, B, M, X, K] = [inviter, b, m, x, k].map(lxmfHash);
        u.ContactStore.add(I, false, hex(inviter.publicKey));
        u.ContactStore.allow(I);
        u.know(inviter);
        const members = [inviter, b, m, x, k];
        const ctl = (groupId, action) => new Map([[GROUP_FIELDS.GROUP_ID, groupId], [GROUP_FIELDS.GROUP_ACTION, action]]);
        const [G1, G2, G3] = ["d1".repeat(16), "d2".repeat(16), "d3".repeat(16)];
        const decoded = async (from = 0) => (await u.decoded(from)).map(({ to, message }) => [to, message]);

        // An invite listing I (the inviter), B, M, X and K. Every key but
        // K's has come (one per invite message). B accepted, X declined
        // (its leave), M and K have not answered.
        for (const keyOf of [inviter, b, m, x]) await u.receive(await inviteChunk(inviter, u.me, G1, members, keyOf));
        await u.receive(await lxm(b, u.me, "", ctl(G1, "accept")));
        await u.receive(await lxm(x, u.me, "", ctl(G1, "leave")));
        assert.deepEqual(Object.fromEntries(u.GroupStore.get(G1).members),
            { [I]: "accepted", [B]: "accepted", [M]: "invited", [X]: "left", [K]: "invited", [ME]: "invited" }, on);
        assert.equal(u.ContactStore.get(K)?.publicKey ?? null, null, `${on}: K's key has not come`);
        assert.deepEqual(u.paths, [], `${on}: nothing asked of anyone before the user answers (e6d5862)`);

        // The user declines: the group is closed at once.
        u.page._declineGroupInvite(G1);
        assert.deepEqual([u.GroupStore.get(G1), u.GroupStore.isClosed(G1), u.GroupMsgStore.get(G1)], [null, true, []], `${on}: closed at once`);
        await settle();
        // The user's own act: the leave goes to lib/lxmf at once for every
        // member on the list but this device and X, who left, whose key is
        // here (lib/lxmf finds the way to each); for K, whose key has not
        // come, the app asks the network for his path, and waits.
        assert.deepEqual(u.sent.map(({ to }) => to).sort(), [I, B, M].sort(), `${on}: the leave handed to lib/lxmf for each member whose key is here`);
        assert.deepEqual([...u.paths].sort(), [K], `${on}: and K's path asked, his key not here yet`);

        // His announce comes: the leave goes to K too, though the group is
        // long closed here.
        announce(u, k);
        await settle();
        const declined = new Map(await decoded());
        assert.deepEqual([...declined.keys()].sort(), [I, B, M, K].sort(),
            `${on}: once to every member on the list that has not left, invited ones included; never X, never this device`);
        assert.deepEqual([...u.fallbacks].sort(), [I, B, M, K].sort(), `${on}: each armed with the propagated fallback, as every group send`);
        for (const [to, msg] of declined) {
            assert.equal(msg.signatureValidated, true, `${on}: signed by this device (${to.slice(0, 8)})`);
            assert.deepEqual([msg.title.toString(), msg.content.toString()], ["", ""], on);
            const g = LXMF.extractGroupFields(msg.fields);
            assert.deepEqual([g.groupId, g.groupAction, g.groupSender, g.members, g.groupName], [G1, "leave", ME, [], null],
                `${on}: GROUP_ID, the action "leave", GROUP_SENDER this device, and nothing else of the group`);
        }
        assert.deepEqual([B, M, K, X].map((h) => u.ContactStore.allowlisted(h)), [false, false, false, false],
            `${on}: sending it allows nobody (only the user's accept does)`);
        assert.equal(u.ContactStore.get(ME), null, `${on}: and this device has no row`);

        // The user's leave of a joined group with the same members and
        // answers: the same message, to the same members.
        for (const keyOf of members) await u.receive(await inviteChunk(inviter, u.me, G2, members, keyOf));
        await u.receive(await lxm(b, u.me, "", ctl(G2, "accept")));
        await u.receive(await lxm(x, u.me, "", ctl(G2, "leave")));
        await u.page._acceptGroupInvite(G2);
        await settle();
        assert.deepEqual([u.alerts, u.GroupStore.get(G2).groupStatus], [[], "active"], on);
        const before = u.sent.length;
        u.page._leaveGroup(G2);
        assert.deepEqual([u.GroupStore.get(G2), u.GroupStore.isClosed(G2)], [null, true], on);
        await settle();
        const left = new Map(await decoded(before));
        assert.deepEqual([...left.keys()].sort(), [...declined.keys()].sort(), `${on}: the same members, invited ones included`);
        for (const [to, msg] of left) {
            assert.deepEqual(controlShape(msg), controlShape(declined.get(to)), `${on}: the leave is the decline's message, but for the group id (${to.slice(0, 8)})`);
        }
        assert.deepEqual(u.storage.sGet("groups_closed_v1"), [[G1, "rejected"], [G2, "left"]], `${on}: each recorded as what the user did`);
    }
});

/**
 * The group info modal's member rows as the real _renderGroupInfoModal
 * draws them for group `G` at `r` (the real h() over a minimal DOM): member
 * hash -> the text of its row's name cell (its label and status mark).
 */
function groupInfoRows(r, G) {
    class Node_ {
        constructor(tag) { this.tag = tag; this.children = []; this.className = ""; this.attrs = {}; this.style = {}; }
        appendChild(child) { this.children.push(child); return child; }
        setAttribute(k, v) { this.attrs[k] = v; }
        addEventListener() {}
        get textContent() { return this.children.map((child) => child.textContent ?? "").join(""); }
    }
    const document = { createElement: (tag) => new Node_(tag), createTextNode: (text) => ({ textContent: text }) };
    const root = new Node_("div");
    const page = { state: { groupInfoId: G, showGroupInfo: true }, root, render() {}, _groupActionsReady: () => true,
        _groupMemberLabel: (hash) => r.ContactStore.name(hash), _paintMemberAvatar() {} };
    compile("_renderGroupInfoModal()", { GroupStore: r.GroupStore, RnsClient: { groupFormerDistroText: () => null }, h: fn("h", "tag, a={}, ...kids", { document }) })(page)();
    const rows = new Map();
    const walk = (node) => {
        if (node.attrs?.["data-member-hash"]) rows.set(node.attrs["data-member-hash"], node.children[1].textContent);
        for (const child of node.children ?? []) walk(child);
    };
    walk(root);
    return rows;
}

test("a decline, received: the decliner's leave (its real bytes) counts at every member as any leave does, from a member still invited: in the creator's group, a member's joined group and a pending one (where the decliner's key is not held yet: the leave carries it); final (a later accept is dropped unproved); said and shown as a member who left, as one that left after accepting is", async () => {
    // James's group model (2026-10-01): "Each person can accept or reject.
    // And each person can leave at any time. Once the group is
    // rejected/left, that person cannot rejoin." A reject reaches the
    // others as the decliner's leave (2026-10-02). Each client checks
    // signatures against the keys its own endpoint holds.
    for (const filter of [true, false]) {
        const on = filter ? "filter on" : "filter off";
        const creator = await sendingClient({ filter });
        const dc = await sendingClient({ filter, name: "Dee" });
        const [bc, pc] = [await sendingClient({ filter }), await sendingClient({ filter })];
        const lc = await sendingClient({ filter, name: "Lee" });
        const ids = [creator.me, dc.me, bc.me, pc.me, lc.me];
        const [A, D, B, P, L] = ids.map(lxmfHash);
        const keyHex = (id) => hex(id.publicKey);
        const at = (x) => x;
        const deliver = async (x, ...packed) => {
            for (const p of packed) await x.receive(p);
        };

        // A creates G with D, B, P and L, and invites each: one message per
        // member key. P has every key but D's so far.
        for (const x of [dc, bc, pc, lc]) creator.know(x);
        const G = creator.GroupStore.create("G", [D, B, P, L]).groupId;
        const invites = (x, without = null) => Promise.all(ids.filter((id) => id !== x.me && id !== without)
            .map((keyOf) => inviteChunk(creator.me, x.me, G, ids.filter((id) => id !== x.me), keyOf)));
        for (const x of [dc, bc, pc, lc]) {
            x.ContactStore.add(A, false, keyHex(creator.me));
            x.ContactStore.allow(A);
            x.know(creator);
            await deliver(x, ...(await invites(x, x === pc ? dc.me : null)));
        }
        assert.deepEqual([dc, bc, pc, lc].map((x) => x.GroupStore.get(G)?.groupStatus), ["pending", "pending", "pending", "pending"], on);
        assert.equal(pc.ContactStore.get(D)?.publicKey ?? null, null, `${on}: P does not have D's key yet`);
        await bc.page._acceptGroupInvite(G);
        await lc.page._acceptGroupInvite(G);
        assert.deepEqual([bc, lc].map((x) => x.GroupStore.get(G).groupStatus), ["active", "active"], on);
        // L's accept reaches the others.
        for (const x of [creator, bc, pc]) await deliver(x, await lxm(lc.me, at(x).me, "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "accept"]])));
        const status = (x, h) => at(x).GroupStore.get(G)?.members.get(h);
        assert.deepEqual([creator, bc, pc].map((x) => [status(x, D), status(x, L)]), [["invited", "accepted"], ["invited", "accepted"], ["invited", "accepted"]], on);

        // D declines, with the real send path. (B's and L's accepts allowed
        // every listed member there, D included, as the trust rule says.)
        const allowedD = () => [creator, bc, pc, lc].map((x) => at(x).ContactStore.allowlisted(D));
        assert.deepEqual(allowedD(), [false, true, false, true], on);
        const declinedFrom = dc.sent.length;
        dc.page._declineGroupInvite(G);
        await settle();
        const declineTo = new Map(dc.sent.slice(declinedFrom).map(({ to, bytes }) => [to, bytes]));
        assert.deepEqual([...declineTo.keys()].sort(), [A, B, P, L].sort(), `${on}: D's leave goes to every listed member`);

        // Each counts it: D left, said once, by D's hash. (The notices about
        // members: not the invite's, nor the user's own join.)
        const notices = (x) => (x.GroupMsgStore.get(G) ?? []).filter((msg) => msg.dir === "system" && msg.actor && !msg.content.startsWith("invited you to"))
            .map((msg) => [msg.content, msg.actor]);
        const proofs = (x) => at(x).proofs.length;
        for (const x of [creator, bc, lc]) {
            const proved = proofs(x);
            await deliver(x, declineTo.get(at(x).own));
            assert.equal(proofs(x), proved + 1, `${on}: proved`);
            assert.equal(status(x, D), "left", `${on}: D left, at ${at(x).own.slice(0, 4)}`);
        }
        // At P, D's key is not here yet. D's leave carries it (RFed-spec
        // Group.md, "The sender's key"): bound, remembered, the signature
        // checked under it, and counted as it arrives, not held for D's key.
        assert.equal(pc.ContactStore.get(D)?.publicKey ?? null, null, `${on}: P holds no key of D's`);
        await deliver(pc, declineTo.get(P));
        assert.deepEqual([status(pc, D), heldEvents(pc, "group-change-held"), pc.GroupStore.heldChanges(), pc.ContactStore.get(D)?.publicKey],
            ["left", [], [], keyHex(dc.me)], `${on}: counted at P on arrival, by the key it carries, which P now holds`);

        // L, who had accepted, leaves, with the real send path: to every
        // listed member that has not left, so not to D.
        const [leftFrom, askedFrom] = [lc.sent.length, lc.paths.length];
        lc.page._leaveGroup(G);
        await settle();
        const leaveTo = new Map(lc.sent.slice(leftFrom).map(({ to, bytes }) => [to, bytes]));
        assert.deepEqual([lc.paths.slice(askedFrom), [...leaveTo.keys()].sort()], [[], [A, B, P].sort()],
            `${on}: L's leave goes to every member that has not left (every key is here, so no path is asked), and nothing goes to D, who declined`);
        for (const [x, h] of [[creator, A], [bc, B], [pc, P]]) await deliver(x, leaveTo.get(h));

        // D and L are shown the same: "left the group", and the door in the
        // member list. The creator's, a joined member's and a pending
        // member's clients alike.
        const systemText = fn("systemMessageText", "m", { ContactStore: creator.ContactStore });
        for (const x of [creator, bc, pc]) {
            const where = `${on}, at ${x === creator ? "the creator" : x === bc ? "a joined member" : "a pending member"}`;
            assert.deepEqual([status(x, D), status(x, L)], ["left", "left"], where);
            assert.deepEqual(notices(x), [["joined the group", L], ["left the group", D], ["left the group", L]], where);
            const rows = groupInfoRows(at(x), G);
            assert.deepEqual([rows.get(D), rows.get(L)], [`${at(x).ContactStore.name(D)} 🚪`, `${at(x).ContactStore.name(L)} 🚪`], where);
        }
        assert.deepEqual([D, L].map((h) => systemText({ dir: "system", content: "left the group", actor: h })),
            [`${creator.ContactStore.name(D)} left the group`, `${creator.ContactStore.name(L)} left the group`], on);

        // Final: D's later accept is dropped unproved, everywhere; D stays left.
        for (const x of [creator, bc, pc]) {
            const proved = proofs(x);
            await deliver(x, await lxm(dc.me, at(x).me, "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "accept"]])));
            assert.equal(proofs(x), proved, `${on}: D's accept dropped unproved`);
            assert.equal(status(x, D), "left", on);
            assert.deepEqual(notices(x).at(-1), ["left the group", L], `${on}: no "joined"`);
        }
        assert.deepEqual(allowedD(), [false, true, false, true], `${on}: and the decline changed nobody's standing`);
    }
});

// ── the allowlist ──────────────────────────────────────────────────────────

test("migration: rows stored before the filter — listed ones become allowlisted, hidden and name-only ones do not", async () => {
    const me = await Identity.create();
    const s = memory();
    const row = (h, extra = {}) => ({ destHash: h, localName: null, messageName: null, announceName: null, legacyName: null, lastSeen: 1, ...extra });
    const [a, b, c, d, e] = ["a", "b", "c", "d", "e"].map((x) => x.repeat(32));
    s.sSet("contacts_v2", [
        row(a),                                          // before hidden rows existed: a contact
        row(b, { hidden: false, nameOnly: false }),      // a listed contact (or an auto-added stranger)
        row(c, { hidden: true }),                        // a group member's or channel poster's
        row(d, { hidden: true, nameOnly: true }),        // a group sender's name only
        row(e, { hidden: false, allowlisted: false }),   // stored by this build: left as it is
    ]);
    const { ContactStore } = stores(me, s);
    assert.deepEqual([a, b, c, d, e].map((h) => ContactStore.allowlisted(h)), [true, true, false, false, false]);
    assert.ok(s.sGet("contacts_v2").every((x) => typeof x.allowlisted === "boolean"), "persisted");
    const again = stores(me, s).ContactStore;
    assert.deepEqual([a, b, c, d, e].map((h) => again.allowlisted(h)), [true, true, false, false, false], "a second load changes nothing");
    assert.deepEqual([c, d].map((h) => again.get(h).hidden), [true, true], "and lists nothing");
});

test("migration, once: every member of a group held as active passes the filter, rows created where none exist (the group trust rule); a pending group's and this device's do not", async () => {
    // James, 2026-10-01: "If the invite is accepted, the other group
    // members are considered allowed." As the phones allowlisted every
    // member at create or accept (iOS createGroupChat / acceptGroupInvite
    // through ensureAllowlistedContact, Android NamesMigration).
    const [me, distro] = await identities(2);
    const ME = lxmfHash(me), DISTRO = lxmfHash(distro);
    const row = (h, extra = {}) => ({ destHash: h, localName: null, messageName: null, messageNameAt: null, announceName: null,
        legacyName: null, lastSeen: 1, hidden: true, nameOnly: false, ...extra });
    const [created, accepted, pending, poster, nameOnly, listed, later, rowless] = ["1", "2", "3", "4", "5", "6", "7", "8"].map((x) => x.repeat(32));
    const junk = "not a destination hash, 32 chars";
    const group = (groupId, groupStatus, members) => ({ groupId, groupName: "G", groupStatus, lastActivity: 1,
        members: [[ME, "accepted"], ...members].map(([hash, status]) => ({ hash, status })) });
    const groups = [
        group("a".repeat(32), "active", [[created, "invited"], [nameOnly, "accepted"], [listed, "accepted"], [DISTRO, "invited"], [junk, "invited"]]),  // created here
        group("b".repeat(32), "active", [[accepted, "accepted"], [rowless, "left"]]),                                                                // accepted here
        group("c".repeat(32), "pending", [[pending, "accepted"]]),                                                                                    // not accepted
    ];
    const contacts = (allowlistedKey) => [
        row(created), row(accepted), row(pending), row(poster), row(nameOnly, { nameOnly: true, messageName: "Nell" }),
        row(listed, { hidden: false }), row(ME),
    ].map((c) => (allowlistedKey ? { ...c, allowlisted: false } : c));
    const OWN = [ME, me.hashHex, DISTRO];

    // A user who already ran round 2's first step (every row has the key),
    // and one who runs both now (no row has it).
    for (const ranFirstStep of [true, false]) {
        const s = memory();
        s.sSet("contacts_v2", contacts(ranFirstStep));
        s.sSet("groups_v1", groups);
        const { ContactStore, GroupStore } = stores(me, s);
        assert.equal(ContactStore.allowHeldGroupMembers(GroupStore.getAll(), OWN), ranFirstStep ? 5 : 4,
            `members allowed now (first step ran before: ${ranFirstStep})`);
        const allowed = (h) => ContactStore.allowlisted(h);
        assert.deepEqual([created, accepted, nameOnly, listed, rowless].map(allowed), [true, true, true, true, true],
            "every member of a group held as active: a hidden row, a name-only row, a listed one, and one with no row");
        assert.deepEqual([pending, poster, ME].map(allowed), [false, false, false],
            "a pending group's member, a channel poster and this device stay as they are");
        assert.deepEqual([ContactStore.get(DISTRO), ContactStore.get(junk)], [null, null], "no row for this device's distro, nor for a member that is no hash");
        const made = ContactStore.get(rowless);
        assert.deepEqual([made.hidden, made.nameOnly, made.allowlisted, made.publicKey], [true, false, true, null],
            "a member with no row gets a hidden, allowlisted one (iOS ensureAllowlistedContact)");
        assert.deepEqual([ContactStore.get(nameOnly).nameOnly, ContactStore.get(nameOnly).messageName], [false, "Nell"], "a name-only row is one no longer; its name kept");
        assert.deepEqual([created, accepted, nameOnly, rowless].map((h) => ContactStore.get(h).hidden), [true, true, true, true], "and nothing is listed");
        assert.equal(ContactStore.isContact(listed), true, "a listed row stays listed");
        assert.equal(s.sGet("groupMembersAllowlisted"), 2, "recorded with this version's marker");
        assert.ok(s.sGet("contacts_v2").some((c) => c.destHash === rowless && c.allowlisted === true), "persisted");

        // Once: a member met afterwards is not allowlisted by a later load.
        ContactStore.keep(later);
        GroupStore.updateMember("b".repeat(32), later, "accepted");
        const again = stores(me, s);
        assert.equal(again.ContactStore.allowHeldGroupMembers(again.GroupStore.getAll(), OWN), 0);
        assert.deepEqual([created, rowless, later].map((h) => again.ContactStore.allowlisted(h)), [true, true, false], "persisted, and run once");
    }

    // Who ran the narrower first version (23af39f: hidden rows only, marker
    // `true`) runs this one once more: its name-only, listed and row-less
    // members are allowed now.
    const s = memory();
    s.sSet("contacts_v2", contacts(true).map((c) => ([created, accepted].includes(c.destHash) ? { ...c, allowlisted: true } : c)));
    s.sSet("groups_v1", groups);
    s.sSet("groupMembersAllowlisted", true);
    const narrow = stores(me, s);
    assert.equal(narrow.ContactStore.allowHeldGroupMembers(narrow.GroupStore.getAll(), OWN), 3);
    assert.deepEqual([nameOnly, listed, rowless].map((h) => narrow.ContactStore.allowlisted(h)), [true, true, true]);
    assert.equal(s.sGet("groupMembersAllowlisted"), 2);

    // What the session does once its identity is loaded (sessionStartsWork,
    // where the session runs: LXMF_BEHAVIOUR.md §11.1) runs it once the
    // groups hold this device's delivery hash, with this device's hashes and
    // its distro's: here over the stores above.
    const fresh = memory();
    fresh.sSet("contacts_v2", contacts(false));
    fresh.sSet("groups_v1", groups);
    const held = stores(me, fresh);
    const order = [];
    const migrate = held.GroupStore.migrateOwnMemberHash;
    held.GroupStore.migrateOwnMemberHash = function () { order.push("migrateOwnMemberHash"); return migrate.call(this); };
    const allow = held.ContactStore.allowHeldGroupMembers;
    held.ContactStore.allowHeldGroupMembers = function (list, ownHashes) { order.push(["allowHeldGroupMembers", ownHashes]); return allow.call(this, list, ownHashes); };
    fn("sessionStartsWork", "", {
        GroupStore: held.GroupStore, ContactStore: held.ContactStore, ChannelPostNamesStore: { adoptLegacy() {} },
        ownLxmfDestinationHash: () => ME, IdMgr: { hash: me.hashHex }, DistroManager: { lxmfDeliveryHash: DISTRO },
    })();
    assert.deepEqual(order, ["migrateOwnMemberHash", ["allowHeldGroupMembers", OWN]], "after migrateOwnMemberHash(), with this device's hashes and its distro's");
    assert.deepEqual([created, accepted, nameOnly, listed, rowless].map((h) => held.ContactStore.allowlisted(h)), [true, true, true, true, true]);
    assert.deepEqual([pending, poster, ME].map((h) => held.ContactStore.allowlisted(h)), [false, false, false]);
    assert.equal(held.ContactStore.get(DISTRO), null);

    // It runs where the session starts, after IdMgr.load() and before the
    // first message can arrive: App.start in a page that runs the session,
    // App._enterApp once the welcome screen has made or imported the
    // identity, and SessionWorker.startSession in the shared worker, once.
    const start = methodBody("async start()");
    const work = start.indexOf("if (SESSION_HERE) sessionStartsWork();");
    assert.ok(work > start.indexOf("if (!loaded) {") && start.indexOf("if (!loaded) {") > start.indexOf("IdMgr.load()"), "App.start: after IdMgr.load()");
    assert.ok(work < start.indexOf("ActiveTab.start"), "App.start: before the first message can arrive");
    const enter = methodBody("async _enterApp()");
    assert.ok(enter.includes("if (SESSION_HERE) sessionStartsWork();") && enter.indexOf("sessionStartsWork();") < enter.indexOf("ActiveTab.start"),
        "App._enterApp: before the first message can arrive");
    const session = methodBody("startSession()");
    assert.ok(session.trimStart().startsWith("if (this.started) return this._lockAgain();"), "the worker: once");
    const there = session.indexOf("this.started = true;\n            sessionStartsWork();");
    assert.ok(there > session.indexOf("if (!(await IdMgr.load())) return;") && session.indexOf("if (!(await IdMgr.load())) return;") !== -1,
        "the worker: after IdMgr.load()");
    assert.ok(there < session.indexOf("ActiveTab.start"), "the worker: before the first message can arrive");
    assert.equal(app.split("\n").filter((line) => /\bsessionStartsWork\(\);/.test(line) && !/^\s*(?:\/\/|\/?\*)/.test(line)).length, 3,
        "run there, and nowhere else");
});

test("the Identity screen says where a distro identity is received: with the filter on, add the sending device first (#distro-receive-hint); off, only the step on that device; and this device's address either way", () => {
    // "Add another device" onto the web is strict (James, 2026-09-30): the
    // transfer comes from the other device's own address, which the filter
    // drops unless that device is a contact here. The filter is off unless
    // the user turns it on (James, 2026-10-01), and off nothing drops it, so
    // the hint is shown only while it is on.
    class El {
        constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.style = {}; this.className = ""; }
        appendChild(c) { this.children.push(c); return c; }
        setAttribute(k, v) { this.attrs[k] = String(v); }
        addEventListener() {}
        get text() { return this.children.map((c) => (c instanceof El ? c.text : c.textContent)).join(" "); }
        find(pred) {
            for (const c of this.children) {
                if (!(c instanceof El)) continue;
                if (pred(c)) return c;
                const f = c.find(pred);
                if (f) return f;
            }
            return null;
        }
    }
    const document = { createElement: (tag) => new El(tag), createTextNode: (text) => ({ textContent: text }) };
    const h = fn("h", "tag, a={}, ...kids", { document });
    const kvRow = fn("kvRow", "key, value, opts = {}", { h, navigator: {}, setTimeout });
    const OWN = "0123456789abcdef0123456789abcdef";
    const section = (DistroManager, ownHash = OWN, filterOn = true) => compile("_buildDistroIdentitySection()", {
        h, kvRow, DistroManager, RnsClient: { ownHash }, ownLxmfDestinationHash: () => OWN, PrivacyFilter: { on: filterOn },
    })({ state: {} })();

    const receive = section({ has: false });
    const hint = receive.find((c) => c.attrs.id === "distro-receive-hint");
    assert.ok(hint, "a hint where the user receives it (no distro identity yet: Generate / Import)");
    assert.match(hint.text, /first add that device as a contact here/);
    // By which address: the phones show the Distro address first, with its
    // own Contact link and the "Add another device" button, but the
    // transfer is signed as the device, so a contact made from the distro
    // link leaves it dropped (review of 23af39f).
    assert.match(hint.text, /by its own address: the Contact link under “This device” on its Identity screen/,
        "the section the phones call “This device”");
    assert.match(hint.text, /\(“Device Identity” on a web page\)/, "and this page calls “Device Identity”");
    assert.match(methodBody("_buildDeviceIdentitySection()"), /h\("h3", \{\}, "Device Identity"\)/, "as this page titles it");
    assert.match(hint.text, /not its Distro address\. The transfer comes from the device's own address, so a contact made from its Distro address does not let it through/);
    assert.match(hint.text, /turn the Privacy filter off/);
    assert.match(hint.text, /dropped and nothing appears/);
    assert.match(hint.text, /“Add another device”/, "named as the phones and this page name it");
    const address = receive.find((c) => c.className === "kv-row" && /This device/.test(c.text));
    assert.ok(address, "this device's address, to give the other device");
    assert.match(address.text, new RegExp(OWN));
    assert.match(section({ has: false }, null).find((c) => c.className === "kv-row" && /This device/.test(c.text)).text,
        new RegExp(OWN), "before the router is up, from the identity");

    assert.equal(receive.find((c) => c.attrs.id === "distro-receive-steps"), null, "one hint, not two");

    // Filter off (the web's default): no word of contacts or the filter,
    // the step on the other device, and this device's address.
    const open = section({ has: false }, OWN, false);
    assert.equal(open.find((c) => c.attrs.id === "distro-receive-hint"), null, "no add-device hint while the filter is off");
    const steps = open.find((c) => c.attrs.id === "distro-receive-steps");
    assert.ok(steps, "the step on the other device");
    assert.match(steps.text, /choose “Add another device” on that device and send to this device's address:/);
    assert.doesNotMatch(steps.text, /contact|Privacy filter|dropped/);
    assert.match(open.find((c) => c.className === "kv-row" && /This device/.test(c.text)).text, new RegExp(OWN));

    const sending = section({ has: true, lxmfDeliveryHash: "d".repeat(32), hash: "e".repeat(32), pubKey: "f".repeat(128), exportLxmaUri: () => "lxma://x" });
    assert.equal(sending.find((c) => c.attrs.id === "distro-receive-hint"), null, "not on the sending side");
    assert.equal(sending.find((c) => c.attrs.id === "distro-receive-steps"), null);
});

test("the user allowlists a peer by adding it, writing to it, or creating a group with it", async () => {
    const me = await Identity.create();
    const { ContactStore, MsgStore } = stores(me);
    const peer = await Identity.create();
    const P = lxmfHash(peer);
    ContactStore.keep(P, hex(peer.publicKey));   // a stranger kept while the filter was off
    assert.equal(ContactStore.allowlisted(P), false);
    const send = compile("sendMessage(contact, content, attachments = [])", { ContactStore, MsgStore, console: quiet })({
        _initialized: false, sendingIdentity: () => ({ hash: lxmfHash(me) }),
    });
    send(ContactStore.get(P), "hello back");
    assert.equal(ContactStore.allowlisted(P), true, "the user's own DM allowlists the recipient");
    assert.equal(ContactStore.isContact(P), false, "and makes no contact of them: allowlisting lists nothing");

    // Add Contact, New Conversation (a hash or an lxma:// link) and the
    // harness's addPeer: listed and allowlisted, all through _addContact
    // (contacts_explicit.test.mjs drives them).
    for (const signature of ["_renderAddContactModal()", "_renderDirectForm(top, scroll, footer)"]) {
        assert.match(methodBody(signature), /this\._addContact\(hash, publicKey\);/, signature);
    }
    assert.match(methodBody("_addContact(destHash, publicKey = null)"), /ContactStore\.add\(destHash, false, publicKey\);\s+ContactStore\.allow\(c\.destHash\);/);
    assert.match(app, /addPeer\(destHash, publicKeyHex\) \{[\s\S]*?App\._addContact\(destHash, publicKeyHex \|\| null\);/);
    // Creating a group allowlists its members (iOS createGroupChat), never a
    // self address (GROUPS-DISTRO-DESIGN.md §9.2): the form creates through
    // RnsClient.createGroup.
    assert.match(methodBody("_renderGroupForm(top, scroll, footer)"), /RnsClient\.createGroup\(name, selected\)/);
    assert.match(methodBody("createGroup(groupName, memberHashes)"), /for \(const hash of memberHashes\) if \(!mine\.has\(hash\)\) ContactStore\.allow\(hash\);/);
});

test("an allowlisted hidden row stays allowlisted and hidden: a co-member's DMs are a conversation and pass; adding keeps the mark", async () => {
    // _acceptGroupInvite allowlists members and keeps them hidden; the
    // message handler keeps the row hidden on a DM (James, 2026-10-02: a
    // DM makes no contact), as _handleDistroBlob does for a distro sender.
    const r = await recipient();
    const member = await Identity.create();
    const M = lxmfHash(member);
    r.ContactStore.allow(M);
    assert.deepEqual([r.ContactStore.isContact(M), r.ContactStore.allowlisted(M)], [false, true], "allowlisted and hidden");

    r.packet(await lxm(member, r.me, "first DM"));
    await settle();
    assert.deepEqual([r.ContactStore.isContact(M), r.ContactStore.allowlisted(M)], [false, true], "still hidden, still allowlisted");
    r.packet(await lxm(member, r.me, "second DM"));
    await settle();
    assert.deepEqual(r.MsgStore.get(M).map((m) => m.content), ["first DM", "second DM"]);
    assert.equal(r.proofs.length, 2, "both proved");

    // add() on its own, and keep(), leave the mark as it is either way.
    const other = "c".repeat(32);
    r.ContactStore.add(other);
    r.ContactStore.add(other);
    assert.equal(r.ContactStore.allowlisted(other), false, "add() does not allowlist");
    r.ContactStore.allow(other);
    r.ContactStore.add(other, true);
    r.ContactStore.keep(other);
    assert.equal(r.ContactStore.allowlisted(other), true);
});

test("distro fan-out is never filtered: a stranger's message to the distro is stored as a conversation, not a contact, and not allowlisted", async () => {
    const [me, distro, stranger] = await identities(3);
    const S = lxmfHash(stranger), D = lxmfHash(distro);
    const self = { ownHash: lxmfHash(me), _pendingTickets: new Map(), _onMsg: [], _learnDistroSibling() {}, _keepAttachments() {},
        _distroBlobs: Promise.resolve(), _endpoint: { known: () => null } };
    const { ContactStore, MsgStore, PrivacyFilter } = stores(me, memory(), { RnsClient: self });
    assert.equal(PrivacyFilter.on, true);
    const packed = await lxm(stranger, D, "to your distro");
    const blob = Buffer.concat([Buffer.from(D, "hex"), await distro.encrypt(Uint8Array.from(packed.subarray(16)))]);
    // Anything that asked the filter would throw inside the method and be
    // reported as a dropped blob (false).
    const trap = new Proxy({}, { get: () => { throw new Error("the distro path asked the privacy filter"); } });
    installMethods(self, {
        ...recordEnv(), DistroManager: { has: true, identity: distro, lxmfDeliveryHash: D }, Buffer, Date,
        DistroSeen: { check: () => false, forget() {} }, Harness: { event() {}, error() {} },
        ContactStore, MsgStore, PrivacyFilter: trap, console: quiet, sentTimeMs, ownLxmfDestinationHash: () => lxmfHash(me),
        readMessage, isRefusal, refuseAsPython, readChannelSync, readGroupSync, groupEntriesOfPayload, isDeliveryNotification, notificationTicketOf,
        distroControlType: LXMF.distroControlType, distroSentCopyFromFields: LXMF.distroSentCopyFromFields, sentHashFromFields: LXMF.sentHashFromFields,
        DISTRO_ATTACHMENT_PLACEHOLDER: constValue("DISTRO_ATTACHMENT_PLACEHOLDER"),
    }, [...RECORD_METHODS, "_handleDistroBlob(distroHash, blob)", "async _handleDistroBlobNow(distroHash, blob)"]);
    assert.equal(await self._handleDistroBlob(null, blob), true);
    assert.deepEqual(MsgStore.get(S).map((x) => x.content), ["to your distro"]);
    assert.deepEqual([ContactStore.get(S).hidden, ContactStore.isContact(S), ContactStore.allowlisted(S)], [true, false, false],
        "a plain row, as iOS and Android make (ensureContact): hidden, no contact (James, 2026-10-02)");
});

// ── RFed SPEC §17.14: the direct path routes as both phones do ──────────────

let clock = Date.now() / 1000;
/** The full packing of a message from `from` to `to` whose fields map is
 *  `fieldsHex` byte for byte (a float or uint 64 key, a 0xFC of any type:
 *  no Map packs these), signed by `from`. */
async function rawLxm(from, to, content, fieldsHex) {
    const dest = Buffer.from(lxmfHash(to), "hex"), src = Buffer.from(lxmfHash(from), "hex");
    const head = Buffer.from(msgpack.encode([msgpack.float64(clock += 1), Buffer.alloc(0), Buffer.from(content)]));
    assert.equal(head[0], 0x93);
    const payload = Buffer.concat([Buffer.from([0x94]), head.subarray(1), Buffer.from(fieldsHex, "hex")]);
    const hash = sha256(Buffer.concat([dest, src, payload]));
    return Buffer.concat([dest, src, await from.sign(Buffer.concat([dest, src, payload, hash])), payload]);
}

test("the direct path routes a message as Android (DeliveryPolicy.directRoute) and iOS do, by integer keys and by a custom field that is a str or bin: a float key is no field, a uint 64 key is one, and a 0xFB/0xFC of another type is none, so a group message is never taken for a transfer or a sent copy; the privacy filter reads the same fields as the handler", async () => {
    const r = await recipient();
    const [friend, member] = await identities(2);
    const F = lxmfHash(friend), M = lxmfHash(member);
    r.ContactStore.add(F);
    r.ContactStore.allow(F);
    // A member of a group the user holds, not allowlisted: known (a
    // transfer from it is offered), but its DM is dropped.
    const G = r.GroupStore.create("G", [F, M]).groupId;
    r.ContactStore.keep(M);
    assert.deepEqual([r.PrivacyFilter.knows(M), r.PrivacyFilter.allows(M)], [true, false]);
    const KEY = "ab".repeat(64), R = "0123456789abcdef".repeat(2);
    const ascii = (s) => Buffer.from(s, "ascii").toString("hex");
    const str = (s) => (s.length < 32 ? (0xa0 | s.length).toString(16) : "d9" + s.length.toString(16).padStart(2, "0")) + ascii(s);
    const bin = (s) => "c4" + s.length.toString(16).padStart(2, "0") + ascii(s);
    const f64 = (x) => { const b = Buffer.alloc(9); b[0] = 0xcb; b.writeDoubleBE(x, 1); return b.toString("hex"); };
    const u64 = (n) => "cf" + n.toString(16).padStart(16, "0");
    const A0 = "cca0", FB = "ccfb", FC = "ccfc";
    const TRANSFER = LXMF.DISTRO_TRANSFER_TYPE, SENT = LXMF.DISTRO_SENT_TYPE;
    const route = async (fieldsHex, from = friend) => {
        const hash = lxmfHash(from);
        const was = { groups: r.self.groups.length, transfers: r.self.transfers.length, dms: r.MsgStore.get(hash).length, events: r.events.length };
        r.packet(await rawLxm(from, r.me, "hi", fieldsHex));
        await settle();
        if (r.self.transfers.length > was.transfers) return `transfer:${r.self.transfers.at(-1)[2]}`;
        if (r.self.groups.length > was.groups) return `group:${r.self.groups.at(-1)[3].groupId}`;
        if (r.MsgStore.get(hash).length > was.dms) return "dm";
        if (r.events.slice(was.events).some((e) => e.kind === "sent-copy-drop")) return "sentcopy-drop";
        return "dropped";
    };
    // [what, fields map, the route Android and iOS take]
    const cases = [
        ["control: a group message", "81" + A0 + str(G), `group:${G}`],
        ["control: a transfer, str", "82" + FB + str(TRANSFER) + FC + str(KEY), `transfer:${KEY}`],
        ["control: a transfer, bin", "82" + FB + bin(TRANSFER) + FC + "c480" + ascii(KEY), `transfer:${KEY}`],
        ["control: a sent copy", "82" + FB + str(SENT) + FC + str(R), "sentcopy-drop"],
        ["float 64 160.0 for 0xA0, a valid id", "81" + f64(160) + str(G), "dm"],
        ["float 64 160.0 for 0xA0, \"xyz\"", "81" + f64(160) + str("xyz"), "dm"],
        ["float 64 1.0 for key 1 of 0xD1", "81" + "ccd1" + "81" + f64(1) + str(G), "dm"],
        ["0xFC = 5 beside a group id", "83" + A0 + str(G) + FB + str(TRANSFER) + FC + "05", `group:${G}`],
        ["0xFC = 5 alone", "82" + FB + str(TRANSFER) + FC + "05", "dm"],
        ["0xFC = [key] beside a group id", "83" + A0 + str(G) + FB + str(TRANSFER) + FC + "91" + str(KEY), `group:${G}`],
        ["0xFC = true beside a group id", "83" + A0 + str(G) + FB + str(TRANSFER) + FC + "c3", `group:${G}`],
        ["0xFB = [transfer] beside a group id", "83" + A0 + str(G) + FB + "91" + str(TRANSFER) + FC + str(KEY), `group:${G}`],
        ["0xFB = [sent] beside a group id", "83" + A0 + str(G) + FB + "91" + str(SENT) + FC + str(R), `group:${G}`],
        ["0xFB = [sent] alone", "82" + FB + "91" + str(SENT) + FC + str(R), "dm"],
        ["float 64 251.0 for 0xFB (transfer) beside a group id", "83" + A0 + str(G) + f64(251) + str(TRANSFER) + FC + str(KEY), `group:${G}`],
        ["float 64 252.0 for 0xFC", "82" + FB + str(TRANSFER) + f64(252) + str(KEY), "dm"],
        ["float 64 251.0 for 0xFB (sent) beside a group id", "83" + A0 + str(G) + f64(251) + str(SENT) + FC + str(R), `group:${G}`],
        ["uint 64 0xFB (transfer)", "82" + u64(0xfb) + str(TRANSFER) + FC + str(KEY), `transfer:${KEY}`],
        ["uint 64 0xFC (transfer)", "82" + FB + str(TRANSFER) + u64(0xfc) + str(KEY), `transfer:${KEY}`],
        ["uint 64 0xFB (sent) beside a group id", "83" + A0 + str(G) + u64(0xfb) + str(SENT) + FC + str(R), "sentcopy-drop"],
    ];
    const got = [];
    for (const [what, fieldsHex] of cases) got.push([what, await route(fieldsHex)]);
    assert.deepEqual(got, cases.map(([what, , want]) => [what, want]));

    // From the member: a transfer is offered (it is known), anything else
    // that is no group message is its DM, dropped. So the filter's reading
    // of a transfer shows, and it is the handler's.
    const fromMember = [
        ["a transfer", "82" + FB + str(TRANSFER) + FC + str(KEY), `transfer:${KEY}`],
        ["0xFC = 5 alone: a DM", "82" + FB + str(TRANSFER) + FC + "05", "dropped"],
        ["float 64 251.0 for 0xFB: a DM", "82" + f64(251) + str(TRANSFER) + FC + str(KEY), "dropped"],
        ["uint 64 0xFB: a transfer", "82" + u64(0xfb) + str(TRANSFER) + FC + str(KEY), `transfer:${KEY}`],
    ];
    const gotM = [];
    for (const [what, fieldsHex] of fromMember) gotM.push([what, await route(fieldsHex, member)]);
    assert.deepEqual(gotM, fromMember.map(([what, , want]) => [what, want]));
});
