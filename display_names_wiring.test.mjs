/**
 * DISPLAY NAMES IN THE APP — LXMF-rust/DISPLAY_NAMES.md as app.js applies it.
 *
 * These run the real shipped code from app.js (object literals and method
 * bodies, extracted and compiled over stubs: test_app_source.mjs), with real
 * identities (lib/reticulum), lib/lxmf packing and lib/lxmf's client (on
 * lxmf-tests/helpers.js's medium, a propagation node there too), real
 * channel envelopes (lib/rfed_channel.js) and the real name stores:
 *
 *   §4.1  DMs and group envelopes carry the name (key 0 of the 0xD1 map)
 *         as bin under the ledger; the decision is made once and kept on
 *         the record, so the direct send and the propagated copy are the
 *         same bytes; a delivery proof records it, a propagation never does.
 *   §10   group envelopes carry the group entries in the form
 *         GROUP_ENTRIES_IN_RETICHAT_FIELD selects; the app reads both.
 *   §4.2  channel posts carry the Channel Display Name by the channel rule.
 *   §5.1  contacts hold localName / messageName / announceName.
 *   §5.2  a received name is taken by the signature table, on the direct,
 *         group and distro paths.
 *   §5.3  one resolver: labels and system notices are named at render.
 *   §5.4  contacts and the own name migrate.
 *   §6    three settings, applied at once.
 *   §2.3  channel posts that fail the key binding plant nothing.
 *
 * Run: node --test display_names_wiring.test.mjs
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Buffer } from "node:buffer";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { concat, fromHex, toHex, utf8 } from "./lib/reticulum/bytes.js";
import {
    Field, OutgoingMessage, packMessage, readMessage, readDeliveryAppData, newNotificationTicket, DELIVERY_LIMIT_BYTES,
    lxmfData, transientIdOf, withStamp,
} from "./lib/lxmf/index.js";
import { addressHexOf, sha256 } from "./lib/hashes.js";
import { groupInfoOf } from "./lib/retichat_message.js";
import {
    distroControlType, distroSentCopyFromFields, distroTransferKeyFromFields, DISTRO_TRANSFER_TYPE, reactionField, setAttachmentFields,
} from "./lib/message_fields.js";
import { GroupDeliveryEvidence } from "./lib/group_fallback.js";
import {
    channelLxmPack, channelLxmUnpack, channelIdentity, channelDeliveryHash,
} from "./lib/rfed_channel.js";
import * as Rfed from "./lib/rfed.js";
import * as DN from "./lib/display_name.js";
import * as RF from "./lib/retichat_field.js";
const { applyGroupFields } = RF;
import { SendTransfers, propagationFailure } from "./lib/send_progress.js";
import { ChannelPublishes, CHANNEL_PUBLISH_PATH } from "./lib/channel_publish.js";
import { NameLedger, ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { formatSize } from "./lib/attachment_limits.js";
import { Medium, addClient, addNode } from "./lxmf-tests/helpers.js";
import {
    app, methodBody, compile, install, installMethods, build, fn, constValue, memoryStorage, messageHandler,
    RECORD_METHODS, recordEnv, GROUP_STATUS_METHODS, groupStatusEnv, installGroupSelf,
    failOnSilentThrows,
} from "./test_app_source.mjs";
import {
    lxm as packedLxm, recordOf, lxmfHash, hex, appFunction, groupRule, groupClient, GROUP_FIELDS, Identity,
} from "./test_group_net.mjs";

failOnSilentThrows();

// ── fixtures ────────────────────────────────────────────────────────────────

const memory = memoryStorage;
const nowSecs = () => Math.floor(Date.now() / 1000);
const quiet = { log() {}, warn() {}, error() {} };
const Harness = { recordInbound() {}, event() {}, error() {} };

/** The real ContactStore over `storage`, as a page load builds it. */
function contactStore(storage) {
    const store = build("ContactStore", {
        sGet: storage.sGet, sSet: storage.sSet, Date, toHex, fromHex, readDeliveryAppData,
        migrateContact: DN.migrateContact, contactName: DN.contactName, shortHash: DN.shortHash,
        cleanDisplayName: DN.clean, acceptMessageNameAt: DN.acceptMessageNameAt,
        PeerRatchets: { rowAdded() {} },
    });
    store.init();
    return store;
}
const msgStore = (storage) => build("MsgStore", { sGet: storage.sGet, sSet: storage.sSet, Harness, Date });
/** The real PrivacyFilter over `storage`, as a page load builds it. The
 *  web's filter is off unless the user turns it on (James, 2026-10-01);
 *  these tests are about it on, so it is stored on first, as the Settings
 *  switch stores it, unless `storage` already holds a choice. `RnsClient`
 *  is the client whose record (_recordOf) its lib/lxmf hook reads. */
function privacyFilter(storage, ContactStore, GroupStore, RnsClient) {
    if (storage.sGet("filterStrangers") === null) storage.sSet("filterStrangers", true);
    const filter = build("PrivacyFilter", {
        sGet: storage.sGet, sSet: storage.sSet, ContactStore, GroupStore, Harness, Buffer, RnsClient, toHex, groupInfoOf,
        distroControlType, distroSentCopyFromFields, distroTransferKeyFromFields, DISTRO_TRANSFER_TYPE, ...groupRule(),
    });
    filter.init();
    return filter;
}

// ── §5.4 / §5.1 contacts ───────────────────────────────────────────────────

test("§5.4 contacts migrate as they load: nameCustomized → localName, else legacyName, placeholders dropped", () => {
    const s = memory();
    const a = "a".repeat(32), b = "b".repeat(32), c = "c".repeat(32), d = "d".repeat(32), e = "e".repeat(32), f = "f".repeat(32);
    s.sSet("contacts_v2", [
        { destHash: a, displayName: "My Al", nameCustomized: true, publicKey: null, lastSeen: 6 },
        { destHash: b, displayName: "Bobby", nameCustomized: false, publicKey: null, lastSeen: 5 },
        { destHash: c, displayName: "?cccccccc", nameCustomized: false, publicKey: null, lastSeen: 4 },
        { destHash: d, displayName: "Retichat", nameCustomized: false, publicKey: null, lastSeen: 3 },
        { destHash: e, displayName: "Anonymous Peer", nameCustomized: false, publicKey: null, lastSeen: 2 },
        // Migrated by the first three-slot build: the name went to messageName.
        { destHash: f, localName: null, messageName: "Fred", announceName: null, publicKey: null, lastSeen: 1 },
    ]);
    const store = contactStore(s);
    const slots = (h) => [store.get(h).localName, store.get(h).messageName, store.get(h).legacyName];
    assert.deepEqual(slots(a), ["My Al", null, null]);
    assert.deepEqual(slots(b), [null, null, "Bobby"], "legacyName: its origin is unknown");
    assert.deepEqual(slots(c), [null, null, null]);
    assert.deepEqual(slots(d), [null, null, null], "the unnamed Android sender's placeholder");
    assert.deepEqual(slots(e), [null, null, null], "MeshChatX's, Columba's and lxmd's placeholder");
    assert.deepEqual(slots(f), [null, null, "Fred"], "moved out of messageName");
    assert.equal(store.name(b), "Bobby", "a legacy name still shows");
    assert.equal(store.name(c), "cccccccc…", "the placeholder is gone; the resolver's short hash shows");
    assert.equal(store.name(d), "dddddddd…");
    const saved = s.sGet("contacts_v2");
    assert.ok(saved.every((x) => !("displayName" in x) && !("nameCustomized" in x) && "legacyName" in x), "persisted in the new shape");
    assert.equal(store.listed().length, 6, "migrated rows stay listed");

    // §5.1: legacyName is dropped by a named announce, and by an accepted
    // 0xD1 — and then the contact's own names win over it.
    store.updateFromAnnounce(b, { appData: msgpack.encode([null, null, []]) });
    assert.equal(store.get(b).legacyName, "Bobby", "an announce without a name keeps it");
    store.updateFromAnnounce(b, { appData: msgpack.encode([Buffer.from("Robert"), 8]) });
    assert.deepEqual([store.get(b).legacyName, store.name(b)], [null, "Robert"], "a named announce drops it");
    assert.equal(store.acceptMessageName(f, DN.nameState("Fred"), "invalid", nowSecs()), false);
    assert.equal(store.get(f).legacyName, "Fred", "an ignored 0xD1 keeps it");
    assert.equal(store.acceptMessageName(f, DN.CLEAR, "validated", nowSecs()), true);
    assert.deepEqual([store.get(f).legacyName, store.name(f)], [null, "ffffffff…"], "an accepted clear drops it");
});

test("§5.1 announce names are replaced on every announce and cleared by a nameless one", () => {
    const store = contactStore(memory());
    const h = "d".repeat(32);
    store.add(h);
    store.updateFromAnnounce(h, { appData: msgpack.encode([Buffer.from("Ann"), 8]) });
    assert.equal(store.get(h).announceName, "Ann");
    assert.equal(store.name(h), "Ann");
    store.updateFromAnnounce(h, { appData: msgpack.encode([Buffer.from("Anonymous Peer"), 8]) });
    assert.equal(store.get(h).announceName, null, "MeshChatX/Columba placeholder is no name");
    store.updateFromAnnounce(h, { appData: msgpack.encode(["Ann2", null, []]) });
    store.updateFromAnnounce(h, { appData: msgpack.encode([null, null, []]) });
    assert.equal(store.get(h).announceName, null);
});

test("§5.4 the old web announce suffix: an announce loses it, for the announcing hash only", () => {
    const store = contactStore(memory());
    const h = "0123456789abcdef0123456789abcdef";
    store.add(h);
    // The pre-09-23 web announce: raw name bytes, the suffix its own hash's.
    store.updateFromAnnounce(h, { appData: Buffer.from("Alice (0123456789ab)") });
    assert.equal(store.get(h).announceName, "Alice");
    store.updateFromAnnounce(h, { appData: msgpack.encode([Buffer.from("Alice (0123456789AB)"), null, []]) });
    assert.equal(store.get(h).announceName, "Alice", "the list form too, hex in any case");
    store.updateFromAnnounce(h, { appData: msgpack.encode([Buffer.from("Alice (fedcba987654)"), null, []]) });
    assert.equal(store.get(h).announceName, "Alice (fedcba987654)", "another hash's hex is part of the name");
    store.updateFromAnnounce(h, { appData: msgpack.encode([Buffer.from("Bob (work)"), null, []]) });
    assert.equal(store.get(h).announceName, "Bob (work)");
    assert.match(methodBody("updateFromAnnounce(destHash, announce)"),
        /readDeliveryAppData\(announce\.appData, \{ address: fromHex\(destHash\) \}\)/, "the shipped call passes the announcing hash");
});

test("§5.4 the old web announce suffix: rows migrated before the rule lose it once, and a name typed afterwards keeps it", () => {
    const s = memory();
    const h = "0123456789abcdef0123456789abcdef", other = "f".repeat(32);
    const row = (destHash, names) => ({ destHash, localName: null, messageName: null, messageNameAt: null, announceName: null,
        legacyName: null, publicKey: null, addedAt: 1, lastSeen: 1, reachable: null, isDistro: false, hidden: false,
        nameOnly: false, allowlisted: true, ...names });
    const q = "abcdef0123456789abcdef0123456789";
    s.sSet("contacts_v2", [
        row(h, { localName: "Lou (0123456789ab)", announceName: "Ann (0123456789ab)", legacyName: "Retichat (0123456789ab)" }),
        row(q, { localName: "Quinn (abcdef012345)" }),               // nothing heard since: legacyName
        row(other, { localName: "Lou (0123456789ab)" }),            // not this contact's own hash
    ]);
    const store = contactStore(s);
    assert.deepEqual([store.get(h).localName, store.get(h).announceName, store.get(h).legacyName], [null, "Ann", null],
        "a localName with the suffix was the old rename pre-fill (James, 2026-10-01): it yields, and the named announce heard since leaves no legacyName");
    assert.deepEqual([store.get(q).localName, store.get(q).legacyName, store.name(q)], [null, "Quinn", "Quinn"],
        "with nothing heard since, it is a legacyName, which the contact's first 0xD1 or named announce replaces");
    store.updateFromAnnounce(q, { appData: msgpack.encode([Buffer.from("Q"), null, []]) });
    assert.deepEqual([store.get(q).legacyName, store.name(q)], [null, "Q"], "replaced by the first named announce");
    assert.equal(store.get(other).localName, "Lou (0123456789ab)");
    assert.equal(s.sGet("ownHashSuffixStripped"), true, "recorded");
    assert.equal(s.sGet("contacts_v2").find((c) => c.destHash === h).localName, null, "persisted");

    // Once: what the user types afterwards is theirs, whatever it looks like.
    store.setLocalName(h, "Lou (0123456789ab)");
    assert.equal(contactStore(s).get(h).localName, "Lou (0123456789ab)", "a later load does not touch it again");
    // A user whose rows are new runs it on nothing, and only once.
    const fresh = memory();
    contactStore(fresh);
    assert.equal(fresh.sGet("ownHashSuffixStripped"), true);
});

test("§5.1 rename: the field holds only the local name, Save untouched changes nothing, empty clears (audit M5)", () => {
    const store = contactStore(memory());
    const h = "e".repeat(32);
    store.add(h);
    store.acceptMessageName(h, DN.nameState("Provided"), "validated", nowSecs());
    assert.match(methodBody("_renderContactInfoModal()"), /value: c\.localName \?\? "",/,
        "the field is pre-filled with the local name only, never the provided one");
    const save = compile("_saveContactInfo()", {
        document: { getElementById: () => ({ value: "" }) }, ContactStore: store,
    });
    const self = { state: { contactInfoHash: h }, render() {} };
    save(self)();
    assert.equal(store.get(h).localName, null, "Save on the untouched field");
    assert.equal(store.get(h).messageName, "Provided", "the provided name is still the provided name");
    assert.equal(store.name(h), "Provided");
    store.setLocalName(h, "  Mine\n");
    assert.equal(store.name(h), "Mine", "cleaned");
    store.setLocalName(h, "");
    assert.equal(store.get(h).localName, null, "cleared");
    assert.equal(store.name(h), "Provided");
    store.add(h, false, "ab".repeat(64));
    assert.equal(store.get(h).messageName, "Provided", "re-adding keeps the names");
});

// ── §5.2 the identity store and the message handler ────────────────────────

/** RnsClient's record methods (RECORD_METHODS) over the endpoint lib/lxmf
 *  checks signatures with: `_rememberLxmfKey` gives it a key, as connect()
 *  gives it every key of lxmfKeysToRemember, and `_knownIdentity` reads what
 *  it holds for a source. */
const keyHolder = (endpoint) => installMethods({ _endpoint: endpoint }, recordEnv(), RECORD_METHODS);

test("the identity store: own identities and contact keys that bind to their hash, nothing else", async () => {
    const store = contactStore(memory());
    const alice = await Identity.create(), mallory = await Identity.create(), me = await Identity.create(), distro = await Identity.create();
    store.add(lxmfHash(alice), false, hex(alice.publicKey));
    // A key that does not produce the hash it is stored under (a pasted
    // lxma:// link with someone else's key) must never validate anything.
    const bob = "b0".repeat(16);
    store.add(bob, false, hex(mallory.publicKey));
    // The keys connect() gives the endpoint, where lib/lxmf looks a
    // message's source up (lxmfKeysToRemember; one it does not hold is
    // "source unknown").
    const keys = appFunction("lxmfKeysToRemember", {
        IdMgr: { has: true, id: me }, DistroManager: { has: true, identity: distro }, ContactStore: store, fromHex, addressHexOf,
    })();
    assert.deepEqual(keys.map(hex).sort(), [alice, me, distro].map((id) => hex(id.publicKey)).sort(),
        "the device's, the distro's and the contact's whose key makes its hash; never mallory's under bob's hash");
    const held = keyHolder(new Medium().add("this device").endpoint);
    for (const publicKey of keys) await held._rememberLxmfKey(publicKey);
    const recall = (hash) => { const identity = held._knownIdentity(hash); return identity ? hex(identity.publicKey) : null; };
    assert.equal(recall(lxmfHash(alice)), hex(alice.publicKey));
    assert.equal(recall(bob), null);
    assert.equal(recall(lxmfHash(me)), hex(me.publicKey));
    assert.equal(recall(lxmfHash(distro)), hex(distro.publicKey));
    assert.equal(recall("f".repeat(32)), null);
    assert.match(methodBody("async connect()"), /\n\s*await this\._rememberLxmfKeys\(\);\n/, "given to the endpoint as the client connects");
    assert.match(methodBody("async _rememberLxmfKeys()"), /for \(const publicKey of lxmfKeysToRemember\(\)\) \{\s*await this\._rememberLxmfKey\(publicKey, endpoint\);/,
        "every key of lxmfKeysToRemember");
});

/**
 * A device `me` receiving: lib/lxmf's client (LxmfClient, on its own
 * endpoint of an lxmf-tests/helpers.js Medium), each message it hands over
 * taken as connect() takes it, one after another: the app's record of it
 * (_recordOf), then the message handler (_takeLxmfMessage), as
 * test_app_source's messageHandler runs them, over the real ContactStore
 * and MsgStore. No privacy filter stands in front, as these tests are about
 * the handler. The keys lib/lxmf checks signatures with are its endpoint's,
 * given as the page gives them: lxmfKeysToRemember at the start,
 * _rememberLxmfKey after (keyKnown). The group handler and the distro
 * transfer are stubbed.
 */
async function makeReceiver(me) {
    const storage = memory();
    const ContactStore = contactStore(storage);
    const MsgStore = msgStore(storage);
    const medium = new Medium();
    const side = await addClient(medium, "this device", { identity: me });
    const lxmf = side.client;
    const self = { _onMsg: [], _pendingTickets: new Map(), groups: [], transfers: [], _endpoint: side.endpoint };
    self._handleGroupMessage = (...a) => self.groups.push(a);
    self._handleDistroIdentityTransfer = (...a) => self.transfers.push(a);
    installMethods(self, { ...recordEnv(), ContactStore }, RECORD_METHODS);
    // What the app's own work leaves in flight (a key handed to the
    // endpoint without waiting), which settle() waits for.
    const live = new Set();
    const remember = self._rememberLxmfKey;
    self._rememberLxmfKey = (...a) => {
        const p = remember(...a);
        live.add(p);
        const done = () => live.delete(p);
        p.then(done, done);
        return p;
    };
    const handle = messageHandler({
        Harness, console: quiet, RnsClient: { ownHash: lxmfHash(me) }, ContactStore, MsgStore,
    })(self);
    let chain = Promise.resolve();
    const errors = [];
    lxmf.on("message", (event) => {
        chain = chain.then(() => handle(event)).catch((e) => { errors.push(e); });
    });
    const keys = appFunction("lxmfKeysToRemember", {
        IdMgr: { has: true, id: me }, DistroManager: { has: false }, ContactStore, fromHex, addressHexOf,
    })();
    for (const publicKey of keys) await self._rememberLxmfKey(publicKey);
    /** Waits until lib/lxmf, the handler and what the app started are done. */
    async function settle() {
        for (let i = 0; i < 1000; i++) {
            const before = [chain, self._heldDecisions];
            await new Promise((r) => setImmediate(r));
            await medium.settle();
            await chain;
            await self._heldDecisions;
            await Promise.allSettled([...live]);
            if (before[0] === chain && before[1] === self._heldDecisions && live.size === 0) {
                if (errors.length) throw errors.shift();
                return;
            }
        }
        throw new Error("the receiver did not settle");
    }
    /** Deliver `packed` (a full packing, or a promise of one) as an
     *  opportunistic packet to lib/lxmf's lxmf.delivery destination. */
    const deliver = async (packed) => {
        packed = await packed;
        await settle();
        lxmf.delivery.emit("packet", { plaintext: Uint8Array.from(packed.subarray(16)), hops: 1, prove: async () => {} });
        await settle();
    };
    return { ContactStore, MsgStore, self, deliver, settle, lxmf, medium, endpoint: side.endpoint, address: lxmf.addressHex };
}

/** `identity`'s key reaches lib/lxmf (_rememberLxmfKey: the endpoint holds
 *  it from now on, as after an announce, or a contact added with it), so
 *  its messages are checked under it from the next one on. */
const keyKnown = (r, identity) => r.self._rememberLxmfKey(identity.publicKey);

/** LXMF timestamps (seconds) that always move forward: §5.2 takes a name
 *  only from a message newer than the last, and two messages packed in the
 *  same millisecond would otherwise tie. */
let clock = Date.now() / 1000;
const tick = () => (clock += 1);

/** A message's full packing (lib/lxmf packMessage: test_group_net.mjs lxm). */
function lxm(from, to, content, fields, signer = from, timestamp = tick()) {
    return packedLxm(from, to, content, fields, { signer, timestamp });
}
const named = (name) => new Map([[0xD1, new Map([[0, Buffer.from(name)]])]]);

test("§5.2 direct messages: validated sets and clears, unknown fills only an empty name, invalid is ignored", async () => {
    const me = await Identity.create(), alice = await Identity.create(), mallory = await Identity.create();
    const r = await makeReceiver(me);
    const A = lxmfHash(alice);

    // First message from a stranger: no key yet, so the source is unknown.
    await r.deliver(lxm(alice, me, "hi", named("Alice")));
    assert.equal(r.ContactStore.get(A).messageName, "Alice", "unknown source fills the empty name");
    await r.deliver(lxm(alice, me, "hi again", named("Alicia")));
    assert.equal(r.ContactStore.get(A).messageName, "Alice", "unknown source never replaces one");
    await r.deliver(lxm(alice, me, "clear?", new Map([[0xD1, new Map([[0, Buffer.alloc(0)]])]])));
    assert.equal(r.ContactStore.get(A).messageName, "Alice", "unknown source never clears");

    // The key arrives (announce or path response): now validated.
    r.ContactStore.get(A).publicKey = hex(alice.publicKey);
    await keyKnown(r, alice);
    await r.deliver(lxm(alice, me, "renamed", named("Alicia")));
    assert.equal(r.ContactStore.get(A).messageName, "Alicia", "validated replaces");
    await r.deliver(lxm(alice, me, "forged", named("Mallory"), mallory));
    assert.equal(r.ContactStore.get(A).messageName, "Alicia", "an invalid signature changes nothing");
    assert.equal(r.MsgStore.get(A).filter((m) => m.dir === "in").length, 5, "every message is still kept, as the reference keeps it");
    await r.deliver(lxm(alice, me, "no field", new Map()));
    assert.equal(r.ContactStore.get(A).messageName, "Alicia", "absent changes nothing");
    await r.deliver(lxm(alice, me, "clear", new Map([[0xD1, new Map([[0, Buffer.alloc(0)]])]])));
    assert.equal(r.ContactStore.get(A).messageName, null, "validated clear");
    await r.deliver(lxm(alice, me, "dict", new Map([[0xD1, new Map([["x", 1]])], [0x10, "Old"]])));
    assert.equal(r.ContactStore.get(A).messageName, null, "a Map is never a name; 0x10 is not read");
});

test("§5.2 group messages name the LXMF source before the group branch (audit H11)", async () => {
    const me = await Identity.create(), bob = await Identity.create();
    const r = await makeReceiver(me);
    const B = lxmfHash(bob);
    r.ContactStore.add(B, false, hex(bob.publicKey));
    await keyKnown(r, bob);
    const fields = new Map([[0xD1, new Map([[0, Buffer.from("Bob")]])], [GROUP_FIELDS.GROUP_ID, "9".repeat(32)], [GROUP_FIELDS.GROUP_SENDER, B]]);
    await r.deliver(lxm(bob, me, "group hello", fields));
    assert.equal(r.self.groups.length, 1, "handed to the group handler");
    assert.equal(r.ContactStore.get(B).messageName, "Bob");
    assert.equal(r.MsgStore.get(B).length, 0, "and not stored as a DM");
});

test("§5.2 the router's handler creates no row for a sender it has none for; the group branch decides", async () => {
    const me = await Identity.create(), carol = await Identity.create();
    const r = await makeReceiver(me);
    const fields = new Map([[0xD1, new Map([[0, Buffer.from("Carol")]])], [GROUP_FIELDS.GROUP_ID, "9".repeat(32)]]);
    await r.deliver(lxm(carol, me, "group hello", fields));
    assert.equal(r.self.groups.length, 1);
    assert.equal(r.ContactStore.get(lxmfHash(carol)), null, "a message the group branch may still drop plants nothing");
});

// ── §5.3 the resolver on every surface ─────────────────────────────────────

test("§5.3 group labels and system notices are resolved when shown, and follow a later name", () => {
    const store = contactStore(memory());
    const h = "f".repeat(32);
    store.add(h);
    const channelNames = new ChannelSenderNames({ get: () => null, set() {} });
    const env = { ContactStore: store, ChannelSenderNamesStore: channelNames, channelPosterName: DN.channelPosterName };
    const systemText = fn("systemMessageText", "m", env);
    const groupLabel = fn("groupSenderLabel", "m", env);
    const channelLabel = fn("channelSenderLabel", "channelName, m", env);
    const notice = { dir: "system", content: "joined the group", actor: h };
    const post = { dir: "in", content: "x", srcHash: h };
    assert.equal(systemText(notice), "ffffffff… joined the group");
    assert.deepEqual(groupLabel(post), { label: "ffffffff…", secondary: null });
    store.acceptMessageName(h, DN.nameState("Fay"), "validated", nowSecs());
    assert.equal(systemText(notice), "Fay joined the group", "the stored notice never froze a name");
    assert.deepEqual(groupLabel(post), { label: "Fay", secondary: null });
    assert.equal(systemText({ dir: "system", content: "You joined \"G\"" }), "You joined \"G\"");
    assert.equal(groupLabel({ dir: "out", srcHash: h }), null, "own messages carry no label");

    assert.deepEqual(channelLabel("public.x", post), { label: "Fay", secondary: null, secondaryKind: null }, "contact chain");
    channelNames.apply("public.x", h, DN.nameState("Pseud"), Date.now());
    assert.deepEqual(channelLabel("public.x", post), { label: "Pseud", secondary: "ffffffff…", secondaryKind: "hash" },
        "the channel name, with the short hash beside it");
    assert.deepEqual(channelLabel("public.y", post), { label: "Fay", secondary: null, secondaryKind: null }, "per channel");
    store.setLocalName(h, "My Fay");
    assert.deepEqual(channelLabel("public.x", post), { label: "My Fay", secondary: "Pseud", secondaryKind: "channel" },
        "the user's own name leads, the channel name goes to the secondary text");
    assert.deepEqual(channelLabel("public.y", post), { label: "My Fay", secondary: null, secondaryKind: null },
        "no channel name there: the contact chain alone");
});

test("§5.3 the channel bubble renders the secondary text in both cases: channel name beside a local name, short hash beside a channel name", () => {
    // A minimal DOM for the real h() and _buildSenderLabel from app.js.
    class Node_ { constructor(tag) { this.tag = tag; this.children = []; this.className = ""; this.attrs = {}; }
        appendChild(c) { this.children.push(c); return c; } setAttribute(k, v) { this.attrs[k] = v; }
        addEventListener() {} get style() { return {}; }
        get textContent() { return this.children.map((c) => c.textContent).join(""); } }
    const document = {
        createElement: (tag) => new Node_(tag),
        createTextNode: (text) => ({ textContent: text }),
    };
    const hEl = fn("h", "tag, a={}, ...kids", { document });
    const buildLabel = compile("_buildSenderLabel(sender)", { h: hEl })({});

    const store = contactStore(memory());
    const x = "a".repeat(32);
    store.add(x);
    const channelNames = new ChannelSenderNames({ get: () => null, set() {} });
    const channelLabel = fn("channelSenderLabel", "channelName, m",
        { ContactStore: store, ChannelSenderNamesStore: channelNames, channelPosterName: DN.channelPosterName });
    const post = { dir: "in", content: "x", srcHash: x };
    channelNames.apply("public.x", x, DN.nameState("Pseud"), Date.now());

    const secondaryOf = (el) => el.children.find((c) => c.tag === "span");

    let el = buildLabel(channelLabel("public.x", post));
    assert.equal(el.className, "msg-sender");
    assert.equal(el.children[0].textContent, "Pseud", "a channel name alone is the main label");
    assert.equal(secondaryOf(el).textContent, "aaaaaaaa…", "with the short hash beside it");
    assert.equal(secondaryOf(el).className, "msg-sender-secondary msg-sender-hash", "grey, and a hash in monospace");

    store.setLocalName(x, "Alex");
    el = buildLabel(channelLabel("public.x", post));
    assert.equal(el.children[0].textContent, "Alex", "the local name is the main label");
    assert.equal(secondaryOf(el).textContent, "Pseud", "the channel name is the secondary text");
    assert.equal(secondaryOf(el).className, "msg-sender-secondary", "grey, in the text face");

    el = buildLabel(channelLabel("public.y", post));
    assert.equal(el.textContent, "Alex");
    assert.equal(secondaryOf(el), undefined, "no channel name: no secondary text");
});

test("§5.3 the grey secondary style is the one both cases share; only the hash is monospace", async () => {
    const css = await readFile(new URL("./style.css", import.meta.url), "utf8");
    const rule = (sel) => {
        const m = css.match(new RegExp(`\\n${sel.replace(".", "\\.")}\\s*\\{([^}]*)\\}`));
        assert.ok(m, `${sel} is missing from style.css`);
        return m[1];
    };
    assert.match(rule(".msg-sender-secondary"), /color:\s*var\(--text-muted\)/);
    assert.doesNotMatch(rule(".msg-sender-secondary"), /font-mono/);
    assert.match(rule(".msg-sender-hash"), /font-family:\s*var\(--font-mono\)/);
});

test("§5.3 no surface builds a name from displayName or a \"?hash\" placeholder any more", () => {
    assert.doesNotMatch(app, /\b(c|contact|existing|stored)\??\.displayName\b/, "no contact.displayName left");
    assert.doesNotMatch(app, /"\?" \+/, "no ?hash labels");
    assert.doesNotMatch(app, /senderName: srcHashHex\.slice|slice\(0, ?12\) : null\)/, "no frozen hash12 channel labels");
    assert.doesNotMatch(app, /senderNameFromFields|fields\.(get|set)\(0x10\b/, "0x10 is retired");
    assert.doesNotMatch(app, /\|\| "Retichat Web"|displayName: "Retichat Web"/, "no placeholder name is sent");
    assert.doesNotMatch(app, /suppressSenderName/, "invites carry the name like any message");
});

test("the group invite notice and the distro import prompt name the sender through the resolver (audit M14)", () => {
    const handler = methodBody("_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)");
    assert.match(handler, /GroupMsgStore\.addSystem\(groupId, `invited you to "\$\{groupName \|\| "Group"\}"`, srcHash\)/);
    // An accept or a leave is about its own source (James's group model,
    // 2026-10-01), so the notice names the source, by hash: counted as it
    // arrives, or once its key is here (a held one).
    assert.match(handler, /this\._takeGroupStatusChange\(lxmfMsg, groupId, srcHash, groupAction, lxmfMsg\)/);
    assert.match(methodBody("_takeGroupStatusChange(lxmfMsg, groupId, src, action, event = null)"), /this\._applyGroupStatusChange\(groupId, src, action, event, packedMessage\(lxmfMsg\)\)/);
    assert.match(methodBody("async _decideHeldGroupChangesNow()"), /this\._applyGroupStatusChange\(entry\.groupId, entry\.src, entry\.action, null, packedHeld\(entry\)\)/);
    assert.match(methodBody("_applyGroupStatusChange(groupId, src, action, event = null, packed = null)"),
        /else GroupMsgStore\.addSystem\(groupId, action === "leave" \? "left the group" : "joined the group", src\)/);
    const transfer = methodBody("_handleDistroIdentityTransfer(lxmfMsg, srcHash, privateKeyHex)");
    assert.match(transfer, /const senderName = ContactStore\.name\(srcHash\);/);
});

// ── §5.4 / §6 own names ────────────────────────────────────────────────────

function ownNames(storage, rns = { applyAnnounceName() {} }) {
    const names = build("OwnNames", {
        sGet: storage.sGet, sSet: storage.sSet, RnsClient: rns,
        cleanDisplayName: DN.clean, cleanAnnounceName: DN.cleanAnnounce, migrateOwnDisplayName: DN.migrateOwnDisplayName,
    });
    names.init();
    return names;
}

test("§5.4 the old display name becomes the Message Display Name; placeholders become empty", () => {
    for (const [legacy, configDefault, want] of [
        ["James", "Retichat Web (E2E)", "James"],
        ["Retichat Web", null, null],
        ["Retichat Web (E2E)", "Retichat Web (E2E)", null],
    ]) {
        const s = memory();
        s.sSet("displayName", legacy);
        const names = ownNames(s);
        names.finishMigration(configDefault);
        assert.equal(names.message, want, legacy);
        assert.equal(names.announce, null, "the Announce Display Name starts empty");
        assert.equal(names.channel, null);
        assert.equal(s.sGet("displayName"), null, "the legacy key is gone");
        assert.equal(ownNames(s).message, want, "persisted");
    }
    const fresh = ownNames(memory());
    assert.deepEqual([fresh.announce, fresh.message, fresh.channel], [null, null, null], "all empty by default");
});

test("§6 the three names are independent, cleaned when saved, and the announce name applies at once", () => {
    let applied = 0;
    const s = memory();
    const names = ownNames(s, { applyAnnounceName: () => applied++ });
    assert.equal(names.setMessage("  Me\t"), "Me");
    assert.equal(names.announce, null, "no fallback between names");
    assert.equal(names.channel, null);
    assert.equal(names.setAnnounce("Public Me"), "Public Me");
    assert.equal(applied, 1, "the router gets the new announce name immediately");
    assert.equal(names.setChannel("‮Pseud"), "Pseud", "bidi override stripped");
    assert.equal(names.setMessage(""), null, "cleared");
    const again = ownNames(s);
    assert.deepEqual([again.announce, again.message, again.channel], ["Public Me", null, "Pseud"]);
});

test("§6 Settings shows the three names with the spec's text; the stale announce hint is gone (audit L7)", () => {
    const settings = methodBody("_renderSettingsModal()");
    for (const text of [
        "Announce Display Name",
        "Public. Sent in your announces to the whole network, including other Reticulum apps. Leave empty to stay anonymous.",
        "Message Display Name",
        "Sent inside your messages, only to the people you message.",
        "Channel Display Name",
        "Shown on your channel posts. Anyone who can read a channel can see it. Leave empty to post without a name.",
    ]) assert.ok(settings.includes(text), text);
    assert.doesNotMatch(app, /Shown in your announces on the network/);
    assert.doesNotMatch(methodBody("async _saveSettings()"), /displayName/, "names are not tied to reconnecting");
});

// ── §4.1 sending DMs ───────────────────────────────────────────────────────

/** RnsClient._lxmf, the send edge: what the app hands lib/lxmf's `send`
 *  is recorded (`sent`: the message, how it is to go, its bytes, and the
 *  OutgoingMessage the app follows) instead of sent. The test tells it as
 *  lib/lxmf would: delivered (`_deliveredBy`, a direct proof), or sent
 *  (`_sent`, the propagation node took it). */
function lxmfEdge(me) {
    const sent = [];
    const waiting = new Set();
    return {
        sent,
        addressHex: lxmfHash(me),
        send(message, { method = "auto" } = {}) {
            const outgoing = new OutgoingMessage(message);
            outgoing.methods.push(method === "propagated" ? "propagated" : "direct");
            sent.push({ message, method, outgoing, bytes: Buffer.from(message.packed) });
            for (const check of [...waiting]) check();
            // No recipient here asks a stamp (LXMF_BEHAVIOUR.md §8.4): the
            // send starts, and `ready` settles, a microtask later, as
            // lib/lxmf's does.
            Promise.resolve().then(() => { if (!outgoing.done) outgoing._ready(); });
            return outgoing;
        },
        // No recipient asks a stamp, and none gave a ticket (§8.4).
        ticketFor: () => null,
        costAskedBy: () => null,
        /** Resolves once `count` messages have been handed over. */
        sending(count) {
            return new Promise((resolve, reject) => {
                const check = () => {
                    if (sent.length < count) return;
                    waiting.delete(check);
                    clearTimeout(guard);
                    resolve();
                };
                const guard = setTimeout(() => { waiting.delete(check); reject(new Error(`${sent.length} of ${count} messages were handed to lib/lxmf`)); }, 5000);
                waiting.add(check);
                check();
            });
        },
    };
}

function makeSender({ me, messageName = "Alice", storage = memory() }) {
    const MsgStore = msgStore(storage);
    const ledger = new NameLedger({ get: storage.sGet, set: storage.sSet });
    const timers = [];
    const edge = lxmfEdge(me);
    const env = {
        MsgStore, Harness, Buffer, console: quiet, Date, fromHex,
        IdMgr: { id: me },
        ContactStore: { setReachable() {}, propagationDelay: () => 5 },
        setTimeout: (f, ms) => { timers.push({ f, ms }); return timers.length; },
        clearTimeout() {},
        applyDisplayName: DN.applyToFields,
        NameLedgerStore: ledger, OwnNames: { message: messageName },
        Field, packMessage, newNotificationTicket, setAttachmentFields, DELIVERY_LIMIT_BYTES, formatSize, propagationFailure,
        withStamp, toHex,
        LXMF_PROPAGATION_FORM_OVERHEAD: constValue("LXMF_PROPAGATION_FORM_OVERHEAD"),
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // the propagated copy's "failed" listener reads it
    };
    const self = {
        _onMsg: [], _pendingTickets: new Map(), _pendingTimeouts: new Map(),
        // The sends this session made (LXMF_BEHAVIOUR.md §11.1).
        _liveSends: new Set(),
        // The propagated copies still to go, by message (RnsClient._propagationCopies).
        _propagationCopies: new Map(),
        // The DMs whose stamp is being made (RnsClient._stampingSends, §8.4).
        _stampingSends: new Map(),
        _sendTransfers: new SendTransfers(), _onSendProgress: [],
        _cfg: { propagationNodeHash: "b".repeat(32) },
        sendingIdentity: () => ({ identity: me, hash: lxmfHash(me), isDistro: false }),
        _lxmf: edge,
        // The recipient's key, given to lib/lxmf's endpoint before each send.
        _rememberLxmfKey: async () => {},
        // Text only: no attachment's bytes to read.
        _attachmentFieldNow: () => null,
    };
    install(self, env, [
        "async _dispatchMessage(contact, outMsg)",
        "async _sendPacket(contactHash, publicKeyHex, content, messageId, onProof, onError, same = null)",
        "async _propagateMessage(contact, outMsg)", "_signerFor(srcHash)",
        "async _packDM(contactHash, sender, { content, timestamp, ticket, name = null, attachments = null })",
        "_followTransfer(outgoing, convHash, msgId, leg)",
        "_decideMessageName(sourceHex, recipientHex)", "_recordNameDelivered(contactHash, msgId)",
        "_armSendCeiling(contactHash, msgId)", "_failSending(contactHash, msgId, why = null)",
        "_followStamp(outgoing, contactHash, messageId)",
    ]);
    // _dispatchMessage starts the propagated copy and does not wait for it.
    const copying = [];
    const propagate = self._propagateMessage;
    self._propagateMessage = (...a) => { const p = propagate(...a); copying.push(p); return p; };
    const send = async (contact, content) => {
        const record = MsgStore.add(contact.destHash, { dir: "out", content, status: "sending", srcHash: lxmfHash(me), destHash: contact.destHash });
        await self._dispatchMessage(contact, record);
        return record;
    };
    /** Every direct message delivered (its proof), and every propagated copy taken by the node. */
    const prove = () => { for (const s of edge.sent) if (s.method !== "propagated") s.outgoing._deliveredBy("direct"); };
    const proveCopies = () => { for (const s of edge.sent) if (s.method === "propagated") s.outgoing._sent(); };
    return {
        self, MsgStore, ledger, timers, edge, send, prove, proveCopies,
        /** What went directly, and the propagated copies: their full packings. */
        get direct() { return edge.sent.filter((s) => s.method !== "propagated").map((s) => s.bytes); },
        get copies() { return edge.sent.filter((s) => s.method === "propagated").map((s) => s.bytes); },
        /** The copies the propagation delay started, handed to lib/lxmf. */
        propagating: () => Promise.all(copying),
    };
}
/** The 0xD1 a message carries, as its recipient reads it (from the payload's bytes). */
const nameIn = (packed) => DN.decodePayload(packed.subarray(96));
const hashOf = async (packed) => (await readMessage(Uint8Array.from(packed))).hashHex;

test("§4.1 a DM carries the Message Display Name as bin until a delivery confirms it (audit H5)", async () => {
    const me = await Identity.create(), peer = await Identity.create();
    const contact = { destHash: lxmfHash(peer), publicKey: hex(peer.publicKey), isDistro: false };
    const s = makeSender({ me });
    await s.send(contact, "first");
    assert.deepEqual(nameIn(s.direct[0]), DN.nameState("Alice"));
    const value = msgpack.decode(s.direct[0].subarray(96))[3].get(0xD1).get(0);
    assert.ok(value instanceof Uint8Array, "bin, not str");
    assert.equal(s.direct[0].subarray(-11).toString("hex"), "ccd18100c405416c696365",
        "the payload ends with the Retichat field after the ticket: {0xD1: {0: bin}}, one-byte key 0");
    await s.send(contact, "second, before any proof");
    assert.deepEqual(nameIn(s.direct[1]), DN.nameState("Alice"), "nothing confirmed yet: still sent");
    s.prove();
    assert.equal(s.ledger.lookup(lxmfHash(me), contact.destHash).digest, DN.digestHex("Alice"), "recorded on DELIVERED");
    await s.send(contact, "third");
    assert.equal(nameIn(s.direct[2]).state, "absent", "confirmed: no name");
});

test("§4.1 the propagated copy carries the same decision, so the same bytes and hash", async () => {
    const me = await Identity.create(), peer = await Identity.create();
    const contact = { destHash: lxmfHash(peer), publicKey: hex(peer.publicKey), isDistro: false };
    const s = makeSender({ me });
    const record = await s.send(contact, "twice");
    await s.timers.find((t) => t.ms === 5000).f();
    await s.propagating();
    assert.equal(s.copies.length, 1);
    assert.ok(s.copies[0].equals(s.direct[0]), "byte-identical");
    assert.equal(await hashOf(s.copies[0]), await hashOf(s.direct[0]), "lib/lxmf's seen hashes see one message");
    assert.deepEqual(s.MsgStore.get(contact.destHash).find((m) => m.id === record.id).lxmfName, DN.nameState("Alice"),
        "the decision is on the record");
    s.proveCopies();
    assert.equal(s.MsgStore.get(contact.destHash).find((m) => m.id === record.id).status, "propagated", "the node took the copy");
    assert.equal(s.ledger.lookup(lxmfHash(me), contact.destHash), null, "a propagated copy never records");
});

test("§4.1 a distro address gets the name on its propagated copy too", async () => {
    const me = await Identity.create(), peer = await Identity.create();
    const contact = { destHash: lxmfHash(peer), publicKey: hex(peer.publicKey), isDistro: true };
    const s = makeSender({ me });
    await s.send(contact, "to a distro");
    await s.timers.find((t) => t.ms === 5000).f(); // the stub's propagation delay
    await s.propagating();
    assert.equal(s.direct.length, 0);
    assert.deepEqual(nameIn(s.copies[0]), DN.nameState("Alice"));
});

test("§4.1 with no Message Display Name nothing is sent, and a name once delivered is cleared once", async () => {
    const me = await Identity.create(), peer = await Identity.create();
    const contact = { destHash: lxmfHash(peer), publicKey: hex(peer.publicKey), isDistro: false };
    const storage = memory();
    const unnamed = makeSender({ me, messageName: null, storage });
    await unnamed.send(contact, "anonymous");
    assert.equal(nameIn(unnamed.direct[0]).state, "absent");
    unnamed.ledger.recordDelivered(lxmfHash(me), contact.destHash, DN.nameState("Old"), nowSecs());
    const again = makeSender({ me, messageName: null, storage });
    await again.send(contact, "cleared");
    assert.equal(nameIn(again.direct[0]).state, "clear", "an empty 0xD1");
    again.prove();
    await again.send(contact, "after");
    assert.equal(nameIn(again.direct[1]).state, "absent", "once");
});

test("§4.1 messages to one's own devices never carry a name", () => {
    for (const sig of ["async _sendDistroSentCopy(recipientHex, title, content, sent = null)", "async _sendDistroViaLxmf()"]) {
        assert.doesNotMatch(methodBody(sig), /applyDisplayName|_decideMessageName|0xD1/, sig);
    }
});

// ── §4.1 group envelopes ───────────────────────────────────────────────────

test("§4.1 group envelopes (invites included) carry the name per member; only a direct delivery records it", async () => {
    const me = await Identity.create(), member = await Identity.create();
    const memberHash = lxmfHash(member);
    const contact = { destHash: memberHash, publicKey: hex(member.publicKey) };
    const storage = memory();
    const ledger = new NameLedger({ get: storage.sGet, set: storage.sSet });
    const env = {
        ContactStore: { get: () => contact, add: () => contact, keep: () => contact },
        Buffer, Date, fromHex, Field, reactionField, packMessage, applyGroupFields, GroupDeliveryEvidence, crypto: globalThis.crypto, console: quiet,
        IdMgr: { id: me }, applyDisplayName: DN.applyToFields, NameLedgerStore: ledger, OwnNames: { message: "Me" },
        STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // an envelope's "failed" listener reads it
    };
    const edge = lxmfEdge(me);
    const self = {
        _lxmf: edge,
        _rememberLxmfKey: async () => {},
        _groupFallbacks: { schedule() { return true; }, prove() {} },
    };
    installMethods(self, env, [
        "async _sendGroupEnvelope(memberHash, content, fields, signer = null, onSubmitted = null, { at = null, name = null, onPacked = null, onGoing = null } = {})",
        "_deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null)",
        "_decideMessageName(sourceHex, recipientHex)",
    ]);

    const invite = self._sendGroupEnvelope(memberHash, "", { groupId: "9".repeat(32), groupAction: "invite", groupSender: lxmfHash(me) });
    await edge.sending(1);
    assert.deepEqual(nameIn(edge.sent[0].bytes), DN.nameState("Me"), "the invite carries the name");
    assert.equal(edge.sent[0].method, "direct");
    assert.equal(ledger.lookup(lxmfHash(me), memberHash), null);
    edge.sent[0].outgoing._deliveredBy("direct");
    await invite;
    assert.equal(ledger.lookup(lxmfHash(me), memberHash).digest, DN.digestHex("Me"), "direct proof records");
    void self._sendGroupEnvelope(memberHash, "hello", { groupId: "9".repeat(32), groupSender: lxmfHash(me) });
    await edge.sending(2);
    assert.equal(nameIn(edge.sent[1].bytes).state, "absent");
    assert.match(methodBody("_deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null)"),
        /if \(method === "direct" && onDelivered\) onDelivered\(\);/, "never on a propagation fulfil");
});

test("§10 the group envelope: old fields now, the 0xD1 map after the switch; the app reads both back the same", async () => {
    const me = await Identity.create(), member = await Identity.create();
    const memberHash = lxmfHash(member);
    const contact = { destHash: memberHash, publicKey: hex(member.publicKey) };
    const sendWith = async (groupFields) => {
        const storage = memory();
        const env = {
            ContactStore: { get: () => contact, add: () => contact, keep: () => contact },
            Buffer, Date, fromHex, Field, reactionField, packMessage, applyGroupFields: groupFields, GroupDeliveryEvidence,
            crypto: globalThis.crypto, console: quiet, IdMgr: { id: me }, applyDisplayName: DN.applyToFields,
            NameLedgerStore: new NameLedger({ get: storage.sGet, set: storage.sSet }), OwnNames: { message: "Me" },
            STAMP_CANCELLED: constValue("STAMP_CANCELLED"), // an envelope's "failed" listener reads it
        };
        const edge = lxmfEdge(me);
        const self = {
            _lxmf: edge,
            _rememberLxmfKey: async () => {},
            _groupFallbacks: { schedule() { return true; }, prove() {} },
        };
        installMethods(self, env, [
            "async _sendGroupEnvelope(memberHash, content, fields, signer = null, onSubmitted = null, { at = null, name = null, onPacked = null, onGoing = null } = {})",
            "_deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null)",
            "_decideMessageName(sourceHex, recipientHex)",
        ]);
        void self._sendGroupEnvelope(memberHash, "", {
            groupId: "9".repeat(32), groupAction: "relay_req", groupSender: lxmfHash(me),
            groupRelaySeen: `${"1".repeat(32)},${"2".repeat(32)}`, groupRelayDone: false,
        });
        await edge.sending(1);
        // As the member's app records it: read by lib/lxmf, checked under the sender's key.
        const received = await recordOf(edge.sent[0].bytes, me);
        assert.equal(received.signatureValidated, true);
        return received;
    };
    const oldForm = await sendWith((fields, group) => RF.applyGroupFields(fields, group, false));
    assert.deepEqual([...oldForm.fields.keys()], [0xD1, 0xA0, 0xA3, 0xA4, 0xA5, 0xA7], "the fields released apps read");
    assert.deepEqual([...RF.retichatMap(oldForm.fields).keys()], [0], "only the name in the map");
    const newForm = await sendWith((fields, group) => RF.applyGroupFields(fields, group, true));
    assert.deepEqual([...newForm.fields.keys()], [0xD1], "no old fields after the switch");
    assert.deepEqual([...RF.retichatMap(newForm.fields).keys()], [0, 1, 4, 5, 6, 8], "one map, ascending keys");
    const shipped = await sendWith(applyGroupFields);
    assert.deepEqual([...shipped.fields.keys()], [...(RF.GROUP_ENTRIES_IN_RETICHAT_FIELD ? newForm : oldForm).fields.keys()],
        "the app sends the form GROUP_ENTRIES_IN_RETICHAT_FIELD selects (false until the switch)");
    for (const received of [oldForm, newForm, shipped]) {
        assert.deepEqual(received.displayName, DN.nameState("Me"));
        const g = received.groupInfo;
        assert.equal(g.groupId, "9".repeat(32));
        assert.equal(g.groupAction, "relay_req");
        assert.equal(g.groupSender, lxmfHash(me));
        assert.deepEqual(g.relaySeen, ["1".repeat(32), "2".repeat(32)]);
        assert.equal(g.relayDone, false);
    }
});

// ── §5.2 the distro path ───────────────────────────────────────────────────

test("§5.2 a message unwrapped from the distro names its sender by the same table", async () => {
    const distro = await Identity.create(), alice = await Identity.create(), mallory = await Identity.create();
    const D = lxmfHash(distro);
    // A device holding the distro (test_group_net.mjs): its Distro path
    // (_handleDistroBlob) over the real stores, the signature checked under
    // the key its endpoint holds for the source (_recordOfRead).
    const u = await groupClient({ distro });
    const A = lxmfHash(alice);
    u.ContactStore.add(A, false, hex(alice.publicKey));
    await u.self._rememberLxmfKey(alice.publicKey);
    const blob = (signer, name, timestamp = tick()) => lxm(alice, D, "via distro", named(name), signer, timestamp);
    await u.receiveDistro(await blob(alice, "Alice"));
    assert.equal(u.distroKept.at(-1), true);
    assert.equal(u.ContactStore.get(A).messageName, "Alice", "validated");
    await u.receiveDistro(await blob(mallory, "Mallory"));
    assert.equal(u.distroKept.at(-1), true);
    assert.equal(u.ContactStore.get(A).messageName, "Alice", "a forged signature is ignored");

    // §5.2 order on the distro path: the LXMF timestamp of the unwrapped
    // message, not the time it was pulled.
    const t = tick() + 1000;
    await u.receiveDistro(await blob(alice, "Alicia", t));
    assert.deepEqual([u.ContactStore.get(A).messageName, u.ContactStore.get(A).messageNameAt], ["Alicia", t]);
    await u.receiveDistro(await blob(alice, "Alice again", t - 500));
    assert.equal(u.ContactStore.get(A).messageName, "Alicia", "an older message pulled late does not undo a newer name");
});

// ── channels: §2.3 binding, §5.2 channel names, §4.2 posting ───────────────

const CHANNEL = "public.names";

function makeChannelReceiver(me, log = quiet) {
    const storage = memory();
    const ContactStore = contactStore(storage);
    const stores = {
        ChannelSenderNamesStore: new ChannelSenderNames({ get: storage.sGet, set: storage.sSet }),
        ChannelPostNamesStore: new ChannelPostNames({ get: storage.sGet, set: storage.sSet }),
    };
    const posts = [];
    const env = {
        Buffer, DistroManager: { has: false }, Harness, console: log, channelLxmUnpack, ContactStore,
        ChannelStore: { getByHash: () => ({ channelName: CHANNEL }), touch() {} },
        ChannelMsgStore: {
            add: (c, m) => posts.push(m),
            held: (c, src, ts) => posts.find((m) => m.srcHash === src && m.timestamp === ts) ?? null,
        },
        ownLxmfDestinationHash: () => lxmfHash(me), sentTimeMs, OwnNames: { channel: null },
        ...stores,
    };
    const self = installMethods({ _channelPublishes: new ChannelPublishes(), _onMsg: [], channelOnScreen: () => null },
        { ...recordEnv(), ContactStore }, RECORD_METHODS);
    const handle = compile("async _handleChannelPacket(packetData)", env)(self);
    return { handle, ContactStore, posts, ...stores };
}

test("§2.3 a channel post that fails the key binding is dropped and plants no key (audit H3)", async () => {
    const me = await Identity.create(), alice = await Identity.create(), mallory = await Identity.create();
    const r = makeChannelReceiver(me);
    const destHash = await channelDeliveryHash(CHANNEL);
    const payload = msgpack.encode([msgpack.float64(Date.now() / 1000), new Uint8Array(0), utf8("I am Alice"), named("Alice")]);
    const hashed = concat(destHash, fromHex(lxmfHash(alice)), payload);
    const signature = await mallory.sign(concat(hashed, sha256(hashed)));
    const plain = concat(utf8("RTID"), mallory.publicKey, fromHex(lxmfHash(alice)), signature, payload);
    const { identity, hash } = await channelIdentity(CHANNEL);
    assert.equal(await r.handle(Buffer.concat([hash, await identity.encrypt(plain)])), false);
    assert.equal(r.ContactStore.get(lxmfHash(alice)), null, "no contact, no key under Alice's hash");
    assert.equal(r.posts.length, 0);
});

test("SPEC §17.14 \"Repeated keys\": a channel post whose payload repeats a key is refused whole, as LXMF-rust's channel unpack refuses it, with one line: nothing stored, no key or name remembered; the same post without the repeat is kept", async () => {
    const me = await Identity.create(), alice = await Identity.create();
    const lines = [];
    const push = (...a) => lines.push(a.map(String).join(" "));
    const r = makeChannelReceiver(me, { log: push, warn: push, error: push });
    const A = lxmfHash(alice);
    const post = async (fieldsHex) => {
        const destHash = await channelDeliveryHash(CHANNEL);
        const payload = concat(Uint8Array.of(0x94), msgpack.encode(msgpack.float64(Date.now() / 1000)), msgpack.encode(new Uint8Array(0)),
            msgpack.encode(utf8("hello")), fromHex(fieldsHex));
        const hashed = concat(destHash, fromHex(A), payload);
        const signature = await alice.sign(concat(hashed, sha256(hashed)));
        const plain = concat(utf8("RTID"), alice.publicKey, fromHex(A), signature, payload);
        const { identity, hash } = await channelIdentity(CHANNEL);
        return Buffer.concat([hash, await identity.encrypt(plain)]);
    };
    // { 0xD1: { 0: bin "Pseud" }, 0x0F: "a", 0x0F: "b" }
    const repeated = await post("83" + "ccd1" + "81" + "00" + "c405" + Buffer.from("Pseud").toString("hex") + "cc0f" + "a161" + "cc0f" + "a162");
    const saved = { log: console.log, warn: console.warn, error: console.error };
    Object.assign(console, { log: push, warn: push, error: push });
    let kept;
    try {
        kept = await r.handle(repeated);
    } finally {
        Object.assign(console, saved);
    }
    assert.equal(kept, false, "refused");
    assert.equal(r.posts.length, 0, "nothing stored");
    assert.equal(r.ContactStore.get(A), null, "no row, no key under Alice's hash");
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), null, "no name");
    assert.equal(lines.length, 1, `one line: ${lines.join(" | ")}`);
    assert.match(lines[0], /^\[LXMF\] channel post from [0-9a-f]{12} on #public\.names refused whole: a map at depth 1 repeats a key \(15\)/);
    assert.equal(await r.handle(await post("82" + "ccd1" + "81" + "00" + "c405" + Buffer.from("Pseud").toString("hex") + "cc0f" + "a161")), true, "without the repeat: kept");
    assert.equal(r.posts.length, 1);
});

test("§5.2 a post's 0xD1 sets that sender's channel name, never the contact's name", async () => {
    const me = await Identity.create(), alice = await Identity.create();
    const r = makeChannelReceiver(me);
    const A = lxmfHash(alice);
    const hello = await channelLxmPack(CHANNEL, alice, "hello", DN.nameState("Pseud"));
    assert.equal(await r.handle(hello.wire), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "Pseud");
    assert.equal(r.ContactStore.get(A).messageName, null, "never the contact's messageName");
    assert.equal(r.ContactStore.get(A).publicKey, hex(alice.publicKey), "the bound key is kept");
    assert.deepEqual(r.posts[0], { dir: "in", content: "hello", status: "delivered", srcHash: A, timestamp: hello.tsMs },
        "no frozen label; the time the poster sent it");
    assert.equal(r.ChannelPostNamesStore.channels[CHANNEL].senders.includes(A), true, "noted as a sender (§4.2 rule 2)");
    // A later post (its own millisecond: a post is known by its source and time).
    await r.handle((await channelLxmPack(CHANNEL, alice, "bye", DN.CLEAR, hello.tsMs + 1)).wire);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), null, "cleared");
});

test("§4.2 own posts carry the Channel Display Name by the channel rule, recorded once RFed has them", async () => {
    const me = await Identity.create();
    const storage = memory();
    const posts = new ChannelPostNames({ get: storage.sGet, set: storage.sSet });
    const sent = [];
    const records = [];
    const env = {
        IdMgr: { has: true, id: me }, DistroManager: { has: false }, Buffer, msgpack, Rfed, addressHexOf, toHex: (b) => Buffer.from(b).toString("hex"), console: quiet, channelLxmPack,
        ChannelMsgStore: { add: (c, m) => { records.push(m); return { id: String(records.length), ...m }; }, update: () => ({}), updateStatus: () => ({}), held: () => null },
        ChannelStore: { get: () => ({ channelName: CHANNEL }), touch() {} },
        ChannelPostNamesStore: posts, OwnNames: { channel: "Pseud", message: "Not this one" },
        CHANNEL_PUBLISH_PATH,
    };
    const closed = [];
    // rfed.link. RFed has the post once it answers the /channel/publish
    // request (lib/channel_publish.js): `[channel, post, stamp | nil]`
    // (RFed.md §4.2), the channel's wire form split after its 16 bytes.
    const link = {
        request: (path, data) => {
            assert.equal(path, "/channel/publish");
            const [channel, body, stamp] = Rfed.decode(data.bytes);
            assert.equal(stamp, null, "the node's announce asks no stamp here");
            sent.push(Buffer.concat([channel, body]));
            return {
                once: (event, f) => { if (event === "delivered") f(); },
                response: Promise.resolve({ data: [true] }),
            };
        },
    };
    const self = {
        _onMsg: [], _rfedSendChain: Promise.resolve(), _chanSeenIds: new Set(), _liveSends: new Set(),
        _channelPublishes: new ChannelPublishes(),
        _exchangeIsDown: () => false,
        _ensureChannelSubscribed: async () => {},
        // The node's announce asks no cost of a post, and no hello gave a VIP's own.
        _rfedNode: { cost: null }, _rfedHello: null,
        // No backup: the link is no home link to note an answer on.
        _homeLinks: new Set(),
        // The requests whose packet loss the app decides (none lost here).
        _lossWatch: new Map(),
        _rfedLinkFor: async (path) => { assert.equal(path, CHANNEL_PUBLISH_PATH); return link; },
        _askRfedAnnounce: (why) => closed.push(`announce asked: ${why}`),
        _closeRefusedRfedLink: (key, what) => closed.push(`${key} closed: ${what}`),
    };
    install(self, env, [
        "_setChannelPostStatus(channelName, msgId, status)", "sendingIdentity()", "_rfedPostCost()",
        "_rfedRefusalClosesLink(read, what)", "_heardOn(link)", "_requestKeptWhenLost(link, path, data, options, heardLost)",
        "async _publishChannelPost(channelName, outMsg, poster, { again = false } = {})",
    ]);
    const post = compile("async sendChannelMessage(channelName, content)", env)(self);
    const nameOf = async (wire) => (await channelLxmUnpack(CHANNEL, wire)).displayName;
    await post(CHANNEL, "first");
    assert.deepEqual(await nameOf(sent[0]), DN.nameState("Pseud"), "first post; the channel name, never the message name");
    await post(CHANNEL, "second");
    assert.equal((await nameOf(sent[1])).state, "absent");
    posts.noteSender(CHANNEL, "c0ffee".padEnd(32, "0"), lxmfHash(me), Date.now() + 1);
    await post(CHANNEL, "third");
    assert.deepEqual(await nameOf(sent[2]), DN.nameState("Pseud"), "a new sender posted since");
    env.OwnNames.channel = null;
    await post(CHANNEL, "fourth");
    assert.equal((await nameOf(sent[3])).state, "clear", "unset after a real name: clear once");
    await post(CHANNEL, "fifth");
    assert.equal((await nameOf(sent[4])).state, "absent");
    assert.deepEqual(closed, [], "each post accepted: nothing asked again, nothing closed");
});

test("§5.3 the open DM's header follows a name that arrives while it is open (audit L3)", () => {
    const store = contactStore(memory());
    const h = "a1".repeat(16);
    store.add(h);
    const el = () => ({ textContent: "" });
    const header = { ".header-name": el(), ".header-avatar": el(), ".header-hash": el() };
    const view = { querySelector: (q) => header[q] ?? null };
    const self = {
        state: { activeHash: h },
        root: { querySelector: () => view },
        _refreshNameLabels() { assert.fail("a DM has no sender labels"); },
    };
    const sync = compile("_syncOpenChatChrome()", {
        ContactStore: store, GroupStore: { isGroupChat: () => false }, ChannelStore: { get: () => null },
    })(self);
    let notified = 0;
    store.onChange(() => { notified++; sync(); });
    notified = 0;
    store.acceptMessageName(h, DN.nameState("Zed"), "validated", nowSecs());
    assert.equal(notified, 1, "a new name notifies the store's listeners");
    assert.equal(header[".header-name"].textContent, "Zed");
    assert.equal(header[".header-avatar"].textContent, "Z");
    assert.match(methodBody("_wire()"), /ContactStore\.onChange\(\(\) => \{[\s\S]*?this\._syncOpenChatChrome\(\);/,
        "the app wires the store to the header");
});

// ── §3 rule 1 on received str values (review JS-DN-1) ──────────────────────

/** A signed LXMF message whose fields map is `fieldsBytes`, raw: a str
 *  holding invalid UTF-8 is not one this client writes, a foreign packer
 *  can. Its full packing (destination | source | signature | payload). */
async function rawLxm(from, toHash, fieldsBytes, signer = from, timestamp = tick()) {
    const payload = concat(Uint8Array.of(0x94), msgpack.encode(msgpack.float64(timestamp)),
        msgpack.encode(new Uint8Array(0)), msgpack.encode(utf8("raw")), fieldsBytes);
    const hashed = concat(fromHex(toHash), fromHex(lxmfHash(from)), payload);
    const signature = await signer.sign(concat(hashed, sha256(hashed)));
    return Buffer.from(concat(hashed.subarray(0, 32), signature, payload));
}
const strName = (hexBytes) => Buffer.from(`81ccd18100${(0xa0 | (hexBytes.length / 2)).toString(16)}${hexBytes}`, "hex");
const ALICE_BAD = "416c696365ed";   // "Alice" + a stray 0xED
const ALICIA_STR = "416c69636961";  // "Alicia", valid UTF-8, as str

test("§3 rule 1: a str 0xD1 holding invalid UTF-8 is absent on the direct path; a valid str is a name", async () => {
    const me = await Identity.create(), alice = await Identity.create();
    const r = await makeReceiver(me);
    const A = lxmfHash(alice);
    await r.deliver(rawLxm(alice, lxmfHash(me), strName(ALICE_BAD)));
    assert.equal(r.ContactStore.get(A).messageName, null, "unknown source, but nothing to fill: the value is absent");
    r.ContactStore.get(A).publicKey = hex(alice.publicKey);
    await keyKnown(r, alice);
    await r.deliver(rawLxm(alice, lxmfHash(me), strName(ALICIA_STR)));
    assert.equal(r.ContactStore.get(A).messageName, "Alicia", "a str name is accepted (§2.1)");
    await r.deliver(rawLxm(alice, lxmfHash(me), strName(ALICE_BAD)));
    assert.equal(r.ContactStore.get(A).messageName, "Alicia", "validated, but absent changes nothing — never \"Alice\\uFFFD\"");
    assert.equal(r.MsgStore.get(A).filter((m) => m.dir === "in").length, 3, "the messages themselves are kept");
});

test("§3 rule 1 on channel posts: an invalid str 0xD1 sets no channel name", async () => {
    const me = await Identity.create(), alice = await Identity.create();
    const r = makeChannelReceiver(me);
    const A = lxmfHash(alice);
    const post = async (fieldsBytes) => {
        const destHash = await channelDeliveryHash(CHANNEL);
        const packed = await rawLxm(alice, destHash.toString("hex"), fieldsBytes);
        const plain = concat(utf8("RTID"), alice.publicKey, packed.subarray(16));
        const { identity, hash } = await channelIdentity(CHANNEL);
        return Buffer.concat([hash, await identity.encrypt(plain)]);
    };
    assert.equal(await r.handle(await post(strName(ALICIA_STR))), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "Alicia");
    assert.equal(await r.handle(await post(strName(ALICE_BAD))), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "Alicia", "absent: unchanged");
});

// ── §5.2 the propagated-fetch path ─────────────────────────────────────────

test("§5.2 a message fetched from the propagation node is verified and named by the same table", async () => {
    const me = await Identity.create(), alice = await Identity.create(), mallory = await Identity.create();
    const r = await makeReceiver(me);
    const A = lxmfHash(alice);
    r.ContactStore.add(A, false, hex(alice.publicKey));
    await keyKnown(r, alice);
    // The propagation node (lxmf-tests/helpers.js addNode), lib/lxmf's,
    // holding what was sent to this device: lib/lxmf's client fetches it
    // (/get), and hands each message to the app as any other.
    const node = await addNode(r.medium);
    await r.lxmf.setPropagationNode(node.dest.hash);
    await r.endpoint.remember({ publicKey: node.identity.publicKey, name: "lxmf.propagation" });
    const fetchAll = async (packedMessages) => {
        const held = node.held.get(r.address) ?? new Map();
        node.held.set(r.address, held);
        for (const packed of await Promise.all(packedMessages)) {
            // Its LXMF data, as the node keeps it: encrypted for this device.
            const data = await lxmfData(await readMessage(Uint8Array.from(packed)), me);
            held.set(toHex(await transientIdOf(data)), data);
        }
        const run = r.lxmf.fetch();
        await r.medium.advance(10);
        const fetched = await run;
        await r.settle();
        return fetched;
    };
    await fetchAll([lxm(alice, me, "stored for you", named("Alice"))]);
    assert.equal(r.ContactStore.get(A).messageName, "Alice", "validated");
    await fetchAll([lxm(alice, me, "forged", named("Mallory"), mallory)]);
    assert.equal(r.ContactStore.get(A).messageName, "Alice", "an invalid signature is ignored");
    await fetchAll([rawLxm(alice, lxmfHash(me), strName(ALICE_BAD))]);
    assert.equal(r.ContactStore.get(A).messageName, "Alice", "an invalid-UTF-8 str is absent");
    assert.equal(r.MsgStore.get(A).filter((m) => m.dir === "in").length, 3);

    // §5.2 order: a propagated copy that lands after a later direct message
    // does not bring the old name back.
    const t = tick() + 1000;
    await r.deliver(lxm(alice, me, "direct, later", named("Alicia"), alice, t));
    assert.equal(r.ContactStore.get(A).messageName, "Alicia");
    await fetchAll([lxm(alice, me, "sent earlier, stored at the node", named("Alice"), alice, t - 60)]);
    assert.equal(r.ContactStore.get(A).messageName, "Alicia");
    assert.equal(r.ContactStore.get(A).messageNameAt, t);
});

// ── audit L4: this device is never its own contact ────────────────────────

test("audit L4: group member keys and own channel posts never add this device as a contact", async () => {
    const me = await Identity.create(), bob = await Identity.create();
    const store = contactStore(memory());
    const remember = compile("_rememberGroupMemberKeys(memberKeys, mine = null)", {
        Buffer, addressHexOf, ContactStore: store, console: quiet, ownLxmfDestinationHash: () => lxmfHash(me),
    })({ ownHash: lxmfHash(me), _rememberLxmfKey: async () => {} });
    remember([
        [lxmfHash(me), Buffer.from(me.publicKey).toString("base64")],
        [lxmfHash(bob), Buffer.from(bob.publicKey).toString("base64")],
    ]);
    assert.equal(store.get(lxmfHash(me)), null, "no yourself row");
    assert.equal(store.get(lxmfHash(bob)).publicKey, hex(bob.publicKey), "other members still get their key");

    const r = makeChannelReceiver(me);
    assert.equal(await r.handle((await channelLxmPack(CHANNEL, me, "my own post", DN.ABSENT)).wire), true);
    assert.equal(r.ContactStore.get(lxmfHash(me)), null, "an own post from the channel history");
    assert.equal(r.posts.length, 1, "the post itself is still shown");
});

test("§5.3 an open Group Info modal relabels its members when a name arrives", () => {
    const store = contactStore(memory());
    const me = "e".repeat(32), h = "a2".repeat(16);
    store.add(h);
    const el = (text) => ({ textContent: text, style: {} });
    const row = (hash, text) => {
        const parts = { ".member-name": el(text), ".member-avatar": el(text.charAt(0).toUpperCase()) };
        return { parts, getAttribute: () => hash, querySelector: (q) => parts[q] ?? null };
    };
    const rows = [row(h, DN.shortHash(h)), row(me, "You")];
    const env = { ContactStore: store, ownLxmfDestinationHash: () => me, avatarHue: () => 120,
        GroupStore: { get: () => null }, RnsClient: { _groupSelf: () => new Set([me]) } };
    const self = {
        state: { showGroupInfo: true },
        root: { querySelectorAll: (q) => (q === ".modal-sheet [data-member-hash]" ? rows : []) },
    };
    self._groupMemberLabel = compile("_groupMemberLabel(hash)", env)(self);
    self._paintMemberAvatar = compile("_paintMemberAvatar(avatar, name)", env)(self);
    const refresh = compile("_refreshGroupInfoNames()", env)(self);
    store.acceptMessageName(h, DN.nameState("Zoe"), "validated", nowSecs());
    refresh();
    assert.equal(rows[0].parts[".member-name"].textContent, "Zoe");
    assert.equal(rows[0].parts[".member-avatar"].textContent, "Z");
    assert.equal(rows[1].parts[".member-name"].textContent, "You", "this device stays \"You\"");
    assert.match(methodBody("_wire()"), /ContactStore\.onChange\(\(\) => \{[\s\S]*?this\._refreshGroupInfoNames\(\);/,
        "the app wires the store to the open modal");
    assert.match(methodBody("_renderGroupInfoModal()"), /"data-member-hash": hash/, "the rows it relabels");
});

test("§5.3 system notices stored with a frozen name get an actor when the member can be identified", () => {
    const store = contactStore(memory());
    const alice = "a1b2c3d4".repeat(4), bob = "b0b0b0b0".repeat(4), carol = "c0c0c0c0".repeat(4), carl = "c0c0c0c0" + "d".repeat(24);
    store.add(bob);
    store.acceptMessageName(bob, DN.nameState("Bob"), "validated", nowSecs());
    const nameOf = (h) => store.name(h);
    const legacy = fn("legacyNoticeActor", "content, memberHashes, nameOf", {});
    const members = [alice, bob, carol, carl];
    assert.deepEqual(legacy("?a1b2c3d4 joined the group", members, nameOf), { actor: alice, content: "joined the group" });
    assert.deepEqual(legacy("a1b2c3d4 left the group", members, nameOf), { actor: alice, content: "left the group" });
    assert.deepEqual(legacy("Bob invited you to \"Team A\"", members, nameOf), { actor: bob, content: "invited you to \"Team A\"" });
    assert.equal(legacy("c0c0c0c0 joined the group", members, nameOf), null, "two members share the prefix: left as it is");
    assert.equal(legacy("Mallory joined the group", members, nameOf), null, "no member resolves to it");
    assert.equal(legacy("You joined \"Team A\"", members, nameOf), null, "own notices have no actor");
    assert.equal(legacy("Group \"x\" created", members, nameOf), null);

    const storage = memory();
    const GroupMsgStore = build("GroupMsgStore", { sGet: storage.sGet, sSet: storage.sSet, legacyNoticeActor: legacy, Date });
    const groupId = "9".repeat(32);
    storage.sSet("gmsg_" + groupId, [
        { id: "1", dir: "system", content: "?a1b2c3d4 joined the group" },
        { id: "2", dir: "system", content: "joined the group", actor: bob },
        { id: "3", dir: "in", content: "?a1b2c3d4 joined the group", srcHash: bob },
    ]);
    GroupMsgStore.migrateLegacyNotices([{ groupId, members: new Map(members.map((h) => [h, "accepted"])) }], nameOf);
    const [first, second, third] = GroupMsgStore.get(groupId);
    assert.deepEqual([first.actor, first.content], [alice, "joined the group"], "named when shown from now on");
    assert.deepEqual(second, { id: "2", dir: "system", content: "joined the group", actor: bob }, "new notices untouched");
    assert.equal(third.actor, undefined, "only system notices");
    assert.match(app, /\nGroupMsgStore\.migrateLegacyNotices\(GroupStore\.getAll\(\), \(hash\) => ContactStore\.name\(hash\)\);\n/,
        "run as the page loads");
});

// ── §5.2 order on the direct path ──────────────────────────────────────────

test("§5.2 order: a name is taken only from a message newer than the one that last set or cleared it", async () => {
    const me = await Identity.create(), alice = await Identity.create();
    const r = await makeReceiver(me);
    const A = lxmfHash(alice);
    r.ContactStore.add(A, false, hex(alice.publicKey));
    await keyKnown(r, alice);
    const t = tick() + 1000;
    await r.deliver(lxm(alice, me, "newer", named("New"), alice, t));
    assert.deepEqual([r.ContactStore.get(A).messageName, r.ContactStore.get(A).messageNameAt], ["New", t]);
    await r.deliver(lxm(alice, me, "older, arriving late", named("Old"), alice, t - 10));
    assert.equal(r.ContactStore.get(A).messageName, "New");
    await r.deliver(lxm(alice, me, "older clear", new Map([[0xD1, new Map([[0, Buffer.alloc(0)]])]]), alice, t - 5));
    assert.equal(r.ContactStore.get(A).messageName, "New", "an older clear is ignored too");
    await r.deliver(lxm(alice, me, "repeat", named("New"), alice, t + 10));
    assert.equal(r.ContactStore.get(A).messageNameAt, t + 10, "a repeat of the current name advances the timestamp");
    await r.deliver(lxm(alice, me, "between", named("Mid"), alice, t + 5));
    assert.equal(r.ContactStore.get(A).messageName, "New", "so one older than the repeat loses");
    await r.deliver(lxm(alice, me, "clear", new Map([[0xD1, new Map([[0, Buffer.alloc(0)]])]]), alice, t + 20));
    assert.equal(r.ContactStore.get(A).messageName, null);
    await r.deliver(lxm(alice, me, "old name after the clear", named("New"), alice, t + 15));
    assert.equal(r.ContactStore.get(A).messageName, null, "the clear stands");
    assert.equal(r.ContactStore.get(A).messageNameAt, t + 20, "persisted with the row");
    assert.equal(JSON.parse(JSON.stringify(r.ContactStore.get(A))).messageNameAt, t + 20);
});

// ── §5.2 senders with no row: kept hidden, named everywhere ───────────────

const GROUP = "9".repeat(32);

/** The message handler with the real _handleGroupMessage behind it. */
async function makeGroupReceiver(me, memberHashes, { switched = false } = {}) {
    const r = await makeReceiver(me);
    const groups = new Map([[GROUP, {
        groupId: GROUP, groupName: "G", groupStatus: "active", lastActivity: 0,
        members: new Map([[lxmfHash(me), "accepted"], ...memberHashes.map((h) => [h, "invited"])]),
    }]]);
    const notices = [];
    const posts = [];
    const GroupStore = {
        get: (id) => groups.get(id) ?? null,
        addPending: (id, groupName, inviter, members) => groups.set(id, {
            groupId: id, groupName, groupStatus: "pending", members: new Map(members.map((h) => [h, "invited"])) }),
        accept: (id) => { groups.get(id).groupStatus = "active"; groups.get(id).members.set(lxmfHash(me), "accepted"); },
        updateMember: (id, h, status) => {
            const was = groups.get(id)?.members.get(h);
            if (was === undefined || was === "left" || was === status) return false;
            groups.get(id).members.set(h, status);
            return true;
        },
        memberStatus: (id, h) => groups.get(id)?.members.get(h),
        isClosed: () => false,
        _save() {},
        // The accepts and leaves held for their source's key (unbounded here).
        _held: [],
        hold(entry) { this._held.push(entry); return null; },
        heldChanges() { return this._held.slice(); },
        release(entry) { this._held = this._held.filter((e) => e !== entry); },
    };
    const GroupMsgStore = {
        addSystem: (id, content, actor) => notices.push({ dir: "system", content, actor }),
        add: (id, m) => posts.push(m),
    };
    const PrivacyFilter = privacyFilter(memory(), r.ContactStore, GroupStore, r.self);
    const own = () => lxmfHash(me);
    r.self.ownHash = own();
    r.self._performGroupRelay = () => {};
    installGroupSelf(r.self, { GroupStore, own: own(), me });
    install(r.self, {
        Buffer, addressHexOf, ContactStore: r.ContactStore, console: quiet, ownLxmfDestinationHash: own,
    }, ["_rememberGroupMemberKeys(memberKeys, mine = null)"]);
    // The accepts and leaves held for their source's key are decided one
    // after another (_heldDecisions), each checked under the key lib/lxmf's
    // endpoint holds for its source (_checkSigned), as app.js decides them.
    r.self._heldDecisions = Promise.resolve();
    const env = {
        GroupStore, GroupMsgStore, ContactStore: r.ContactStore, console: quiet, Date, ownLxmfDestinationHash: own,
        PrivacyFilter, sentTimeMs, Buffer, fromHex, Harness, ...groupStatusEnv({ GROUP_ENTRIES_IN_RETICHAT_FIELD: switched }),
    };
    installMethods(r.self, env, [
        "_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)",
        ...GROUP_STATUS_METHODS,
    ]);
    const systemText = fn("systemMessageText", "m", { ContactStore: r.ContactStore });
    const groupLabel = fn("groupSenderLabel", "m", { ContactStore: r.ContactStore });
    /** The user pressing Accept on a pending invite (the real _acceptGroupInvite). */
    const acceptInvite = compile("async _acceptGroupInvite(groupId)", {
        GroupStore, ContactStore: r.ContactStore, GroupMsgStore, console: quiet,
        RnsClient: { ownHash: own(), _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, _decideHeldGroupChanges: () => r.self._decideHeldGroupChanges(), sendGroupAccept: async () => {},
            _groupSelf: (g) => r.self._groupSelf(g), groupFormerDistroText: () => null },
        alert: (m) => assert.fail(`the accept was held back: ${m}`),
    })({ render() {}, _groupActionsReady: () => true });
    return { ...r, groups, notices, posts, systemText, groupLabel, PrivacyFilter, acceptInvite };
}
const groupFields = (name, action = null, extra = []) => new Map([
    ...(name === null ? [] : [[0xD1, new Map([[0, Buffer.from(name)]])]]),
    [GROUP_FIELDS.GROUP_ID, GROUP],
    ...(action ? [[GROUP_FIELDS.GROUP_ACTION, action]] : []),
    ...extra,
]);

test("§5.2 a group member with no row still gets its name: a hidden row, named on every group surface", async () => {
    const me = await Identity.create(), carol = await Identity.create();
    const C = lxmfHash(carol);
    const r = await makeGroupReceiver(me, [C], { switched: true });   // from the switch an unverifiable accept is held (Group.md, Mixed versions)
    assert.equal(r.ContactStore.get(C), null, "a member the web user has never added and holds no key for");

    const t = tick() + 1000;
    await r.deliver(lxm(carol, me, "", groupFields("Carol", "accept", [[GROUP_FIELDS.GROUP_SENDER, C]]), carol, t));
    const row = r.ContactStore.get(C);
    assert.ok(row, "the name has somewhere to live");
    assert.deepEqual([row.messageName, row.messageNameAt, row.hidden], ["Carol", null, true],
        "source unknown (no key yet): the name fills the empty slot without recording its time");
    assert.equal(r.ContactStore.name(C), "Carol", "the member list's resolver");
    assert.equal(r.ContactStore.isContact(C), false, "not a contact");
    assert.equal(r.ContactStore.listed().some((c) => c.destHash === C), false, "not in the contact list (audit L4)");
    // Her accept waits for her key: with none here, its signature cannot
    // show she sent it (James's group model: an accept is the member's own).
    assert.deepEqual([r.notices.length, r.groups.get(GROUP).members.get(C), r.ContactStore.allowlisted(C)], [0, "invited", false],
        "her accept is held until her key is here: no notice, no status, not allowed");

    // The key arrives: her next message is validated, so it renames her,
    // and her held accept is checked under that key and counted.
    r.ContactStore.get(C).publicKey = hex(carol.publicKey);
    await keyKnown(r, carol);
    await r.deliver(lxm(carol, me, "hi all", groupFields("Caz", null, [[GROUP_FIELDS.GROUP_SENDER, C]]), carol, t + 10));
    assert.equal(r.groups.get(GROUP).members.get(C), "accepted", "her held accept verifies and counts");
    assert.equal(r.systemText(r.notices.at(-1)), "Caz joined the group", "the system notice, named by the resolver");
    assert.equal(r.ContactStore.allowlisted(C), true,
        "a member's accept allowlists it (iOS handleGroupAccept, Android ACCEPT); the row stays hidden");
    assert.deepEqual(r.groupLabel(r.posts.at(-1)), { label: "Caz", secondary: null }, "the group sender label");
    await r.deliver(lxm(carol, me, "old, relayed late", groupFields("Carol", null, [[GROUP_FIELDS.GROUP_SENDER, C]]), carol, t + 5));
    assert.equal(r.ContactStore.name(C), "Caz", "an older group message does not undo it");

    // A DM from her is a conversation, with what the row already holds; it
    // makes her no contact (James, 2026-10-02: only the user adds one).
    await r.deliver(lxm(carol, me, "a DM", new Map(), carol, t + 20));
    assert.equal(r.ContactStore.isContact(C), false, "still no contact");
    assert.equal(r.ContactStore.listed().some((c) => c.destHash === C), false, "not in the contact list");
    assert.equal(r.ContactStore.chats(() => true).some((c) => c.destHash === C), true, "in the chat list, by its conversation");
    assert.equal(r.ContactStore.name(C), "Caz");
    assert.equal(r.ContactStore.get(C).publicKey, hex(carol.publicKey));
});

test("§5.2 a message the group branch drops creates no row; an invite needs an allowlisted inviter", async () => {
    const me = await Identity.create(), dave = await Identity.create(), bob = await Identity.create(), alice = await Identity.create();
    const r = await makeGroupReceiver(me, []);
    const D = lxmfHash(dave), B = lxmfHash(bob), A = lxmfHash(alice);
    const other = "8".repeat(32), third = "7".repeat(32), fourth = "6".repeat(32);
    await r.deliver(lxm(dave, me, "", new Map([[0xD1, new Map([[0, Buffer.from("Dave")]])], [GROUP_FIELDS.GROUP_ID, other],
        [GROUP_FIELDS.GROUP_ACTION, "invite"], [GROUP_FIELDS.GROUP_MEMBERS, `${D},${lxmfHash(me)}`]])));
    assert.equal(r.groups.has(other), false, "a stranger's invite is dropped, as before");
    assert.equal(r.ContactStore.get(D), null, "and leaves no row, so a second invite from him is dropped too");
    await r.deliver(lxm(dave, me, "to an unknown group", new Map([[0xD1, new Map([[0, Buffer.from("Dave")]])], [GROUP_FIELDS.GROUP_ID, other]])));
    assert.equal(r.ContactStore.get(D), null);

    // A key alone vouches for nothing: Bob's arrived with some invite and
    // gives him a hidden row, but he is not allowlisted, so while the
    // filter is on his invite is dropped (until 2026-09-30 any such row
    // could invite).
    r.self._rememberGroupMemberKeys([[B, Buffer.from(bob.publicKey).toString("base64")]]);
    assert.deepEqual([r.ContactStore.get(B).hidden, r.ContactStore.allowlisted(B)], [true, false]);
    const inviteFrom = (who, groupId, members) => lxm(who, me, "", new Map([[0xD1, new Map([[0, Buffer.from("Inviter")]])],
        [GROUP_FIELDS.GROUP_ID, groupId], [GROUP_FIELDS.GROUP_ACTION, "invite"], [GROUP_FIELDS.GROUP_MEMBERS, members],
        [GROUP_FIELDS.GROUP_MEMBER_KEYS, `${B}:${Buffer.from(bob.publicKey).toString("base64")}`]]));
    await r.deliver(inviteFrom(bob, other, `${B},${lxmfHash(me)}`));
    assert.equal(r.groups.has(other), false, "a member's hidden row does not vouch for an invite");

    // Alice is a contact the user added: her invite is processed. The
    // co-member whose key checked out (Bob) is kept, key and all, and is
    // allowed only when the user accepts (James's group trust rule,
    // 2026-10-01: "If the invite is accepted, the other group members are
    // considered allowed"). Until 2026-10-01 the invite itself allowlisted
    // him, as iOS handleGroupInvite and Android INVITE still do, and a
    // declined invite left him allowed.
    r.ContactStore.add(A, false, hex(alice.publicKey));
    await keyKnown(r, alice);
    r.ContactStore.allow(A);
    await r.deliver(inviteFrom(alice, other, `${A},${B},${lxmfHash(me)}`));
    assert.equal(r.groups.get(other)?.groupStatus, "pending", "the invite from an allowlisted contact arrives");
    assert.deepEqual([r.ContactStore.get(B).publicKey, r.ContactStore.allowlisted(B)], [hex(bob.publicKey), false],
        "the co-member's key is kept, and he is not allowed by the invite");
    assert.equal(r.ContactStore.get(B).hidden, true, "and still not listed (audit L4)");
    await r.deliver(inviteFrom(bob, third, `${B},${lxmfHash(me)}`));
    assert.equal(r.groups.has(third), false, "so Bob's own invite is still dropped");
    // The user accepts Alice's group: Bob is allowed, and his invite arrives.
    await r.acceptInvite(other);
    assert.equal(r.groups.get(other).groupStatus, "active");
    assert.equal(r.ContactStore.allowlisted(B), true, "accepting allows every member");
    await r.deliver(inviteFrom(bob, third, `${B},${lxmfHash(me)}`));
    assert.equal(r.groups.get(third)?.groupStatus, "pending", "now Bob's own invite arrives");
    assert.equal(r.systemText(r.notices.at(-1)), "Inviter invited you to \"Group\"", "named by the validated 0xD1");

    // A key for a hash the invite does not list is kept but not allowlisted
    // (iOS: memberList.contains).
    const eve = await Identity.create(), E = lxmfHash(eve);
    await r.deliver(lxm(alice, me, "", new Map([[GROUP_FIELDS.GROUP_ID, fourth], [GROUP_FIELDS.GROUP_ACTION, "invite"],
        [GROUP_FIELDS.GROUP_MEMBERS, `${A},${lxmfHash(me)}`],
        [GROUP_FIELDS.GROUP_MEMBER_KEYS, `${E}:${Buffer.from(eve.publicKey).toString("base64")}`]])));
    assert.equal(r.groups.get(fourth)?.groupStatus, "pending");
    assert.deepEqual([!!r.ContactStore.get(E)?.publicKey, r.ContactStore.allowlisted(E)], [true, false]);

    // With the filter off, as on iOS (allowlistDecision: filter-disabled),
    // an invite is processed whoever sends it.
    r.PrivacyFilter.set(false);
    await r.deliver(inviteFrom(dave, "5".repeat(32), `${D},${lxmfHash(me)}`));
    assert.equal(r.groups.get("5".repeat(32))?.groupStatus, "pending", "filter off: a stranger's invite arrives");
    assert.equal(r.ContactStore.allowlisted(D), false,
        "and allows nobody, the inviter included, until the user accepts it (iOS handleGroupInvite still allowlists him)");
});

test("§5.2 a row created only for a group sender's name never lets that sender invite; allowlisting does", async () => {
    const me = await Identity.create(), zed = await Identity.create();
    const r = await makeGroupReceiver(me, []);
    const Z = lxmfHash(zed);
    const other = "8".repeat(32), third = "7".repeat(32);
    const invite = (groupId, t) => lxm(zed, me, "", new Map([[0xD1, new Map([[0, Buffer.from("Zed")]])], [GROUP_FIELDS.GROUP_ID, groupId],
        [GROUP_FIELDS.GROUP_ACTION, "invite"], [GROUP_FIELDS.GROUP_MEMBERS, `${Z},${lxmfHash(me)}`]]), zed, t);

    // Zed is no member and has no row, but knows the id of a group the user
    // holds. His leave (any control message) is dropped and leaves no row
    // (the group trust rule, 2026-10-01); a plain message is processed and
    // names him on a hidden row...
    const t = tick() + 1000;
    await r.deliver(lxm(zed, me, "", groupFields("Zed", "leave", [[GROUP_FIELDS.GROUP_SENDER, Z]]), zed, t - 1));
    assert.deepEqual([r.ContactStore.get(Z), r.notices.length], [null, 0], "a stranger's leave changes nothing");
    await r.deliver(lxm(zed, me, "hello", groupFields("Zed", null, [[GROUP_FIELDS.GROUP_SENDER, Z]]), zed, t));
    assert.deepEqual([r.ContactStore.get(Z)?.messageName, r.ContactStore.get(Z)?.hidden, r.ContactStore.get(Z)?.nameOnly], ["Zed", true, true]);
    assert.equal(r.ContactStore.allowlisted(Z), false, "a name-only row is not allowlisted");
    // ...but his invites are still dropped.
    await r.deliver(invite(other, t + 1));
    assert.equal(r.groups.has(other), false, "the name-only row does not vouch for an invite");
    assert.equal(r.notices.some((n) => /invited you/.test(n.content)), false, "no invite notice");

    // His key arriving as a member does not make the row count either.
    r.self._rememberGroupMemberKeys([[Z, Buffer.from(zed.publicKey).toString("base64")]]);
    assert.equal(r.ContactStore.get(Z).nameOnly, false, "the key clears the name-only mark");
    await r.deliver(invite(third, t + 2));
    assert.equal(r.groups.has(third), false, "a key is no allowlisting");

    // The user allowlisting him (adding him, writing to him) does.
    r.ContactStore.allow(Z);
    assert.equal(r.ContactStore.get(Z).messageName, "Zed", "the name is kept");
    await r.deliver(invite(third, t + 3));
    assert.equal(r.groups.get(third)?.groupStatus, "pending");

    // allow() on a name-only row clears the mark and is persisted; it
    // leaves the row hidden.
    const s = memory();
    const store = contactStore(s);
    store.keep(Z, null, true);
    assert.equal(contactStore(s).get(Z).nameOnly, true, "the mark is persisted");
    store.allow(Z);
    assert.deepEqual([store.get(Z).nameOnly, store.allowlisted(Z), store.isContact(Z)], [false, true, false]);
    assert.equal(contactStore(s).allowlisted(Z), true, "persisted");
    assert.equal(store.allowlisted("6".repeat(32)), false, "no row, not allowlisted");
});

test("audit L4: group members and channel posters are kept as hidden rows, never listed as contacts", async () => {
    const me = await Identity.create(), bob = await Identity.create(), alice = await Identity.create();
    const B = lxmfHash(bob), A = lxmfHash(alice);
    const store = contactStore(memory());
    compile("_rememberGroupMemberKeys(memberKeys, mine = null)", {
        Buffer, addressHexOf, ContactStore: store, console: quiet, ownLxmfDestinationHash: () => lxmfHash(me),
    })({ ownHash: lxmfHash(me), _rememberLxmfKey: async () => {} })([[B, Buffer.from(bob.publicKey).toString("base64")]]);
    assert.equal(store.get(B).hidden, true, "a group member's key");
    assert.equal(store.isContact(B), false);
    assert.deepEqual(store.listed(), []);

    // Accepting an invite keeps every member (their keys, their names)
    // without adding them as contacts.
    const accept = compile("async _acceptGroupInvite(groupId)", {
        GroupStore: { get: () => ({ groupName: "G", members: new Map([[B, "accepted"], [A, "invited"], [lxmfHash(me), "invited"]]) }), accept() {} },
        ContactStore: store, GroupMsgStore: { addSystem() {} }, console: quiet,
        RnsClient: { ownHash: lxmfHash(me), _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, _decideHeldGroupChanges() {}, sendGroupAccept: async () => {},
            _groupSelf: () => new Set([lxmfHash(me)]), groupFormerDistroText: () => null },
        alert: () => assert.fail("keys are all there"),
    });
    store.keep(A, hex(alice.publicKey));
    await accept({ render() {}, _groupActionsReady: () => true })(GROUP);
    assert.deepEqual([store.get(A).hidden, store.get(B).hidden], [true, true]);
    assert.deepEqual([store.allowlisted(A), store.allowlisted(B)], [true, true],
        "and allowlisted: every member passes the privacy filter (iOS acceptGroupInvite, Android)");
    assert.equal(store.get(lxmfHash(me)), null, "never this device");
    assert.deepEqual(store.listed(), []);

    const c = makeChannelReceiver(me);
    assert.equal(await c.handle((await channelLxmPack(CHANNEL, alice, "a post", DN.nameState("Pseud"))).wire), true);
    assert.equal(c.ContactStore.get(A).hidden, true, "a channel poster's bound key");
    assert.equal(c.ContactStore.get(A).publicKey, hex(alice.publicKey));
    assert.deepEqual(c.ContactStore.listed(), []);

    // Adding the contact by hand lists the row, names and key included.
    store.acceptMessageName(A, DN.nameState("Alice"), "validated", nowSecs());
    store.add(A);
    assert.equal(store.isContact(A), true);
    assert.deepEqual(store.listed().map((x) => x.destHash), [A]);
    assert.deepEqual([store.get(A).messageName, store.get(A).publicKey], ["Alice", hex(alice.publicKey)]);
    assert.equal(store.keep(A).hidden, false, "keeping a contact leaves it a contact");

    // Rows stored before the flag existed are contacts.
    const s = memory();
    s.sSet("contacts_v2", [{ destHash: B, localName: null, messageName: null, announceName: null, legacyName: null, lastSeen: 1 }]);
    assert.equal(contactStore(s).isContact(B), true);

    for (const method of ["_renderDirectForm(top, scroll, footer)", "_renderGroupForm(top, scroll, footer)"]) {
        const body = methodBody(method);
        assert.match(body, /ContactStore\.listed\(\)/, `${method} lists contacts only`);
        assert.doesNotMatch(body, /ContactStore\.(getAll|chats)\(/, method);
    }
    // The chat list: the contacts and the conversations (a hidden row with
    // DM records), never a hidden row with none (contacts_explicit.test.mjs).
    assert.match(methodBody("_buildSidebarContent()"), /ContactStore\.chats\(\(hash\) => MsgStore\.get\(hash\)\.length > 0\)/);
    assert.doesNotMatch(methodBody("_buildSidebarContent()"), /ContactStore\.(getAll|listed)\(/);
    for (const method of ["async _sendGroupEnvelope(memberHash, content, fields, signer = null, onSubmitted = null, { at = null, name = null, onPacked = null, onGoing = null } = {})", "async openGroupConversation(groupId)",
        "_rememberGroupMemberKeys(memberKeys, mine = null)", "async _handleChannelPacket(packetData)", "async _acceptGroupInvite(groupId)"]) {
        assert.doesNotMatch(methodBody(method), /ContactStore\.add\(/, `${method} never adds a contact`);
    }
});

// ── §5.2 order on channel posts ────────────────────────────────────────────

test("§5.2 channel order: history pulled late never undoes a poster's newer channel name", async () => {
    const me = await Identity.create(), alice = await Identity.create();
    const r = makeChannelReceiver(me);
    const A = lxmfHash(alice);
    const post = async (fields, timestamp) => {
        const destHash = await channelDeliveryHash(CHANNEL);
        const packed = await rawLxm(alice, destHash.toString("hex"), msgpack.encode(fields), alice, timestamp);
        const plain = concat(utf8("RTID"), alice.publicKey, packed.subarray(16));
        const { identity, hash } = await channelIdentity(CHANNEL);
        return Buffer.concat([hash, await identity.encrypt(plain)]);
    };
    const t = tick() + 1000;
    assert.equal(await r.handle(await post(named("New"), t)), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "New");
    assert.equal(await r.handle(await post(named("Old"), t - 100)), true, "the older post is still shown");
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "New", "but its name does not win");
    assert.equal(await r.handle(await post(new Map([[0xD1, new Map([[0, Buffer.alloc(0)]])]]), t - 50)), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "New", "nor does an older clear");
    assert.equal(await r.handle(await post(named("New"), t + 100)), true);
    assert.equal(r.ChannelSenderNamesStore.entry(CHANNEL, A).at, Math.round((t + 100) * 1000), "a newer repeat advances it");
    assert.equal(await r.handle(await post(named("Mid"), t + 50)), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), "New");
    assert.equal(await r.handle(await post(new Map([[0xD1, new Map([[0, Buffer.alloc(0)]])]]), t + 200)), true);
    assert.equal(r.ChannelSenderNamesStore.get(CHANNEL, A), null, "a newer clear");
});

// ── §3 the own announce name ───────────────────────────────────────────────

test("§3 the own Announce Display Name is cleaned with the announce rules: \"Anonymous Peer\" is never broadcast", () => {
    let applied = 0;
    const s = memory();
    const names = ownNames(s, { applyAnnounceName: () => applied++ });
    assert.equal(names.setAnnounce("  anonymous   PEER "), null, "no name, as LXMF-rust's clean_announce");
    assert.equal(names.announce, null);
    assert.equal(applied, 1, "the router is told at once");
    assert.equal(s.sGet("announceDisplayName"), "");
    assert.equal(names.setAnnounce("Anonymous Peers"), "Anonymous Peers", "only the exact placeholder");
    assert.equal(names.setMessage("Anonymous Peer"), "Anonymous Peer", "the Message Display Name is not an announce name");

    const stored = memory();
    stored.sSet("announceDisplayName", "Anonymous Peer"); // saved by the build that cleaned it with clean()
    assert.equal(ownNames(stored).announce, null, "a stored one loads as no name");
    assert.match(methodBody("applyAnnounceName()"), /this\._lxmf\.displayName = OwnNames\.announce;/, "what lib/lxmf announces");
});
