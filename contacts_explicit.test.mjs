/**
 * A CONTACT IS ONLY WHAT THE USER ADDS; EVERYTHING ELSE IS A CONVERSATION OR
 * NOTHING (James, 2026-10-02, after retichat.com showed channel posters as
 * "Tap to chat" contacts: "You don't need to clean up anything. Just prevent
 * adding contacts that aren't explicitly added. The group and channel member
 * messages are only accepted by association.")
 *
 *   - A contact (a listed ContactStore row) is made only by the user: Add
 *     Contact, New Conversation (a hash, an lxmf:// or lxma:// link), "Add
 *     contact" on a conversation's contact-info sheet, and the harness's
 *     RetichatTest.addPeer; all through App._addContact, the one caller of
 *     ContactStore.add. It shows in the chat list with "Tap to chat" until
 *     there is a message (iOS createDirectChat, Android getOrCreateDirectChat
 *     show an empty preview), in the New Conversation list and in the group
 *     picker.
 *   - A stranger's DM (the web's filter is off by default), a distro message
 *     and a distro sent copy keep a hidden row: a CONVERSATION, shown in the
 *     chat list with its preview (never "Tap to chat", even for a message
 *     with no text and no attachment), and nowhere that offers contacts.
 *   - Channel posters and group members are accepted by association: a
 *     hidden row (key, names), shown nowhere. Allowlisting (accepting a
 *     group, the user's own DM) lists nothing.
 *   - Deleting a conversation that is no contact keeps the hidden row (the
 *     key a group still checks signatures with) and takes its allowlisting
 *     away unless a group the user joined lists it, so the privacy filter
 *     drops what it dropped before (the row was a contact and delete removed
 *     it); deleting a contact's removes the contact, as before.
 *   - No clean-up: a row stored without the `hidden` key by an older build
 *     stays a contact.
 *
 * These run the real shipped code: ContactStore, MsgStore, GroupStore,
 * GroupMsgStore, ChannelMsgStore and PrivacyFilter over one storage; lib/lxmf's
 * client with the privacy filter, as connect() gives it, and the real message
 * handler and _handleGroupMessage behind it (test_group_net.mjs groupClient);
 * _handleDistroBlob; _handleChannelPacket with real channel wire bytes;
 * _acceptGroupInvite; and the chat list, the New Conversation form, the group
 * picker, Add Contact and the contact-info sheet, built by their own methods
 * over a small fake DOM.
 *
 * Run: node --test contacts_explicit.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { fromHex } from "./lib/reticulum/bytes.js";
import { addressHexOf } from "./lib/hashes.js";
import * as LXMF from "./lib/message_fields.js";
import { channelLxmPack, channelLxmUnpack } from "./lib/rfed_channel.js";
import * as DN from "./lib/display_name.js";
import { ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { ChannelPublishes } from "./lib/channel_publish.js";
import { lastMessageTime, sentTimeMs } from "./lib/day_markers.js";
import { app, build, compile, fn, install, installMethods, methodBody, memoryStorage, objectLiteral, RECORD_METHODS, recordEnv, failOnSilentThrows } from "./test_app_source.mjs";
import { groupClient, lxm as packedLxm, lxmfHash, hex, GROUP_FIELDS, Identity } from "./test_group_net.mjs";

failOnSilentThrows();

const CHANNEL = "public.general";
const quiet = { log() {}, warn() {}, error() {} };
const keyHex = (identity) => hex(identity.publicKey);
const appFunction = (name, env) => fn(name, app.match(new RegExp(`\\nfunction ${name}\\(([^)]*)\\)`))[1], env);
const short = (hash) => DN.shortHash(hash);

// ── a page: the stores, the receive paths, the screens ─────────────────────

/** A page load over `storage` (async): what connect() builds as far as this
 *  goes (test_group_net.mjs groupClient: ContactStore, GroupStore and
 *  PrivacyFilter, lib/lxmf's client with the privacy filter, the real message
 *  handler and _handleGroupMessage behind it, and the distro path for the
 *  distro identity `distro` the page holds, none unless given), the message
 *  stores and the screens. The privacy filter is the web's default (off)
 *  unless `filter` says otherwise. */
async function page({ me = null, storage = memoryStorage(), filter = null, distro = null } = {}) {
    const { sGet, sSet } = storage;
    if (filter !== null) sSet("filterStrangers", filter);
    const client = await groupClient({ me, storage, distro });
    const { Harness, ContactStore, GroupStore, PrivacyFilter } = client;
    // The message stores keep nothing in memory (each call reads the
    // storage), so these see what the client's receive path stored. Built
    // as app.js binds them: a preview with no text is attachmentPreview's.
    const attachmentPreview = appFunction("attachmentPreview", {});
    const MsgStore = build("MsgStore", { sGet, sSet, Harness, Date, attachmentPreview });
    const GroupMsgStore = build("GroupMsgStore", { sGet, sSet, Date, attachmentPreview });
    const ChannelMsgStore = build("ChannelMsgStore", { sGet, sSet, Date });
    const p = { me: client.me, own: () => client.own, storage, client, rns: client.self, Harness, ContactStore, GroupStore, PrivacyFilter,
        MsgStore, GroupMsgStore, ChannelMsgStore };
    /** deliver(packed): an opportunistic packet to lib/lxmf's client, settled. */
    p.dm = (packed) => client.receive(packed);
    p.ui = screens(p);
    return p;
}

/** The distro path (_handleDistroBlob) of a page holding a distro: hand it
 *  an LXMF message (full packing) addressed to the distro, as RFed fans it
 *  out; resolves to whether it was kept. */
function distroOf(p) {
    const { DistroManager } = p.client;
    return { distro: DistroManager.identity, D: DistroManager.lxmfDeliveryHash,
        deliver: async (packed) => { await p.client.receiveDistro(packed); return p.client.distroKept.at(-1); } };
}

/** _handleChannelPacket over the page's stores: hand it a channel post's wire bytes (async). */
function channelOf(p) {
    return compile("async _handleChannelPacket(packetData)", {
        Buffer, DistroManager: { has: false }, Harness: p.Harness, console: quiet, channelLxmUnpack, ContactStore: p.ContactStore,
        ChannelStore: { getByHash: () => ({ channelName: CHANNEL }), touch() {} }, ChannelMsgStore: p.ChannelMsgStore,
        ownLxmfDestinationHash: p.own, sentTimeMs,
        ChannelSenderNamesStore: new ChannelSenderNames({ get: p.storage.sGet, set: p.storage.sSet }),
        ChannelPostNamesStore: new ChannelPostNames({ get: p.storage.sGet, set: p.storage.sSet }),
    })(installMethods({ _onMsg: [], _channelPublishes: new ChannelPublishes(), channelOnScreen: () => null },
        { ...recordEnv(), ContactStore: p.ContactStore }, RECORD_METHODS));
}

// An hour ago and on, a second a message: sent before anything the user
// writes now, so a conversation's order is the order of this test.
let clock = Date.now() / 1000 - 3600;
/** A full LXMF packing (destination | source | signature | payload), signed
 *  by `from` (async: test_group_net.mjs lxm, lib/lxmf packMessage). */
const lxm = (from, toHash, content, fields = new Map()) => packedLxm(from, toHash, content, fields, { timestamp: (clock += 1) });

// ── the screens, over a small fake DOM ─────────────────────────────────────

class El {
    constructor(tag) {
        this.tagName = String(tag).toUpperCase();
        this.children = [];
        this.attrs = {};
        this.listeners = {};
        this.style = {};
        this.className = "";
        this.parent = null;
        this._text = "";
        this.classList = { add() {}, remove() {}, contains: () => false };
    }
    /** The DOM's appendChild takes one node and drops any other silently
     *  (the Add Contact modal lost its buttons that way until 2026-10-02):
     *  here a second one fails the test. */
    appendChild(c, ...more) {
        assert.equal(more.length, 0, "appendChild takes one node; the DOM drops the rest");
        c.parent = this;
        this.children.push(c);
        return c;
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    addEventListener(type, f) { (this.listeners[type] ??= []).push(f); }
    replaceWith(next) { next.parent = this.parent; this.parent.children[this.parent.children.indexOf(this)] = next; }
    querySelector() { return null; }
    querySelectorAll() { return []; }
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
    *walk() { yield this; for (const c of this.children) yield* c.walk(); }
    all(pred) { return [...this.walk()].filter(pred); }
    find(pred) { return this.all(pred)[0] ?? null; }
    fire(type, event = {}) { for (const f of this.listeners[type] ?? []) f({ target: this, preventDefault() {}, ...event }); }
}
const document = {
    createElement: (tag) => new El(tag),
    createTextNode: (text) => { const t = new El("#text"); t._text = String(text); return t; },
    createDocumentFragment: () => new El("#fragment"),
    getElementById: () => null,
    body: new El("body"),
};
const h = fn("h", "tag, a={}, ...kids", { document });
const classed = (name) => (e) => e.className.split(" ").includes(name);
const button = (root, text) => root.find((e) => e.tagName === "BUTTON" && e.textContent === text);

/** App's own methods for the screens this is about, over the page's stores. */
function screens(p) {
    const paths = [];
    const env = {
        h, document, navigator: {}, ContactStore: p.ContactStore, MsgStore: p.MsgStore, GroupStore: p.GroupStore,
        ChannelStore: { getAll: () => [], get: () => null }, GroupMsgStore: p.GroupMsgStore, ChannelMsgStore: p.ChannelMsgStore,
        avatarHue: appFunction("avatarHue", {}), fmtDate: String, lastMessageTime, systemMessageText: (m) => m.content,
        // The page's RnsClient: the key a contact is added with reaches
        // lib/lxmf's endpoint through it (_addContact, _rememberLxmfKey).
        DistroManager: { has: false, lxmfDeliveryHash: null }, RnsClient: p.rns, ownLxmfDestinationHash: p.own,
        PrivacyFilter: p.PrivacyFilter, alert: (m) => assert.fail(`alert: ${m}`), setTimeout: () => {}, confirm: () => true,
        addressHexOf, fromHex,
    };
    const self = {
        state: { searchQuery: "", activeHash: null, showContactInfo: false, contactInfoHash: null, showAddContact: false, showNewConversation: false },
        root: new El("div"), paths, render() {}, openChat() {}, _groupActionsReady: () => true,
        _requestPathForContact: (hash) => paths.push(hash),
        _buildGroupItem: (g) => h("div", { className: "group-item" }, g.groupName),
        _buildChannelItem: () => h("div", { className: "channel-item" }),
    };
    install(self, env, [
        "_addContact(destHash, publicKey = null)",
        "_buildSidebarContent()",
        "_buildContactItem(c)",
        "_renderAddContactModal()",
        "_renderDirectForm(top, scroll, footer)",
        "_renderGroupForm(top, scroll, footer)",
        "_renderContactInfoModal()",
        "_deleteContact(c)",
    ]);
    /** RetichatTest.addPeer, as the harness calls it. */
    self.addPeer = compile("addPeer(destHash, publicKeyHex)", { ContactStore: p.ContactStore, App: self })({});
    return self;
}

/** The chat list's DM rows: [{name, preview}], the preview's text or null. */
function chatList(p) {
    return p.ui._buildSidebarContent().all(classed("contact-item")).map((e) => ({
        name: e.find(classed("contact-name")).textContent,
        preview: e.find(classed("contact-preview"))?.textContent ?? null,
    }));
}
const chatNames = (p) => chatList(p).map((r) => r.name);
/** The New Conversation form's "Contacts": each row's hash prefix (16 hex). */
function contactsScreen(p) {
    const scroll = new El("div");
    p.ui._renderDirectForm(new El("div"), scroll, new El("div"));
    return scroll.all(classed("group-member-row")).map((r) => r.textContent.match(/[0-9a-f]{16}…/)[0].slice(0, 16));
}
/** The group picker's members: each checkbox's hash. */
function groupPicker(p) {
    const scroll = new El("div");
    p.ui._renderGroupForm(new El("div"), scroll, new El("div"));
    return scroll.all(classed("group-member-check")).map((c) => c.attrs.value);
}
/** Everything the user is shown about `hash` outside the chat list. */
const offered = (p, hash) => ({ contacts: contactsScreen(p).includes(hash.slice(0, 16)), picker: groupPicker(p).includes(hash) });
/** The contact-info sheet for `hash`, drawn. */
function infoSheet(p, hash) {
    p.ui.root = new El("div");
    p.ui.state.contactInfoHash = hash;
    p.ui.state.showContactInfo = true;
    p.ui._renderContactInfoModal();
    return p.ui.root;
}
/** The user typing `text` into the field with this id, then pressing the button. */
function typeAndPress(root, id, text, label) {
    root.find((e) => e.attrs.id === id).fire("input", { target: { value: text } });
    button(root, label).fire("click");
}

// ── conversations that are no contacts ─────────────────────────────────────

test("a stranger's DM with the filter off is a conversation in the chat list, with its preview; not a contact, not offered anywhere", async () => {
    const p = await page();
    assert.equal(p.PrivacyFilter.on, false, "the web's default");
    const stranger = await Identity.create(), S = lxmfHash(stranger);
    await p.dm(await lxm(stranger, p.own(), "hello from nowhere"));

    const row = p.ContactStore.get(S);
    assert.deepEqual([row.hidden, row.allowlisted, p.ContactStore.isContact(S)], [true, false, false], "a hidden row, not allowlisted");
    assert.deepEqual(chatList(p), [{ name: short(S), preview: "hello from nowhere" }], "the conversation, shown by its last message");
    assert.deepEqual(offered(p, S), { contacts: false, picker: false }, "not in the New Conversation list or the group picker");
    assert.deepEqual(p.ContactStore.listed(), []);

    // Its key arrives (an announce), and the user writes back: allowlisted
    // (the web's departure, sendMessage), still no contact.
    p.ContactStore.updateFromAnnounce(S, { appData: null, publicKey: stranger.publicKey });
    const send = compile("sendMessage(contact, content, attachments = [])", { ContactStore: p.ContactStore, MsgStore: p.MsgStore, console: quiet })({
        _initialized: false, sendingIdentity: () => ({ hash: p.own() }),
    });
    send(p.ContactStore.get(S), "hello back");
    assert.deepEqual([p.ContactStore.allowlisted(S), p.ContactStore.get(S).hidden], [true, true], "allowlisting lists nothing");
    assert.deepEqual(chatList(p), [{ name: short(S), preview: "You: hello back" }]);
    assert.deepEqual(offered(p, S), { contacts: false, picker: false });

    // A reload shows the same.
    const again = await page({ me: p.me, storage: p.storage });
    assert.deepEqual([chatNames(again), offered(again, S)], [[short(S)], { contacts: false, picker: false }]);
});

test("a distro message and a distro sent copy are conversations, not contacts", async () => {
    const p = await page({ distro: await Identity.create() });
    const d = distroOf(p);
    const sender = await Identity.create(), S = lxmfHash(sender);
    assert.equal(await d.deliver(await lxm(sender, d.D, "to your distro")), true);
    assert.deepEqual([p.ContactStore.get(S).hidden, p.ContactStore.allowlisted(S)], [true, false]);

    // Another device of this distro wrote to R and propagated its copy here.
    const R = lxmfHash(await Identity.create());
    const copy = new Map([[LXMF.FIELD_CUSTOM_TYPE, LXMF.DISTRO_SENT_TYPE], [LXMF.FIELD_CUSTOM_DATA, R], [LXMF.FIELD_CUSTOM_META, "fe".repeat(16)]]);
    assert.equal(await d.deliver(await lxm(d.distro, d.D, "sent on the phone", copy)), true);
    assert.equal(p.ContactStore.get(R).hidden, true, "the recipient of the user's own message is no contact either");

    assert.deepEqual(chatList(p).sort((a, b) => a.name.localeCompare(b.name)),
        [{ name: short(S), preview: "to your distro" }, { name: short(R), preview: "You: sent on the phone" }]
            .sort((a, b) => a.name.localeCompare(b.name)));
    assert.deepEqual([offered(p, S), offered(p, R)], [{ contacts: false, picker: false }, { contacts: false, picker: false }]);
});

test("a channel post lists nothing anywhere: the poster's hidden row holds its key, with the filter off and on", async () => {
    for (const filter of [null, true]) {
        const p = await page({ filter });
        const poster = await Identity.create(), P = lxmfHash(poster);
        assert.equal(await channelOf(p)((await channelLxmPack(CHANNEL, poster, "hi all", DN.nameState("Pseud"))).wire), true);
        p.ContactStore.updateFromAnnounce(P, { appData: msgpack.encode([Buffer.from("Poster"), null]), publicKey: poster.publicKey });
        const row = p.ContactStore.get(P);
        assert.deepEqual([row.hidden, row.allowlisted, row.publicKey], [true, false, keyHex(poster)], "kept by association");
        assert.deepEqual(chatList(p), [], "no chat-list entry, no 'Tap to chat'");
        assert.deepEqual(offered(p, P), { contacts: false, picker: false });
        assert.deepEqual(chatList(await page({ me: p.me, storage: p.storage })), [], "nor after a reload");
    }
});

test("a group invite and the user's accept keep every member by association: allowed, never listed; a member's DM is a conversation", async () => {
    const p = await page();
    // Fay is a contact the user added (her key from her lxma:// link); she
    // invites the user to a group with Bob, whose key the invite carries.
    const fay = await Identity.create(), bob = await Identity.create(), F = lxmfHash(fay), B = lxmfHash(bob);
    p.ui._addContact(F, keyHex(fay));
    const G = "9".repeat(32);
    await p.dm(await lxm(fay, p.own(), "", new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "invite"],
        [GROUP_FIELDS.GROUP_NAME, "Walkers"], [GROUP_FIELDS.GROUP_MEMBERS, `${F},${B},${p.own()}`],
        [GROUP_FIELDS.GROUP_MEMBER_KEYS, `${B}:${Buffer.from(bob.publicKey).toString("base64")}`]])));
    assert.equal(p.GroupStore.get(G)?.groupStatus, "pending", "the invite arrived");
    assert.deepEqual([p.ContactStore.get(B).hidden, p.ContactStore.get(B).publicKey], [true, keyHex(bob)], "Bob's key, hidden");

    // The user accepts (the real _acceptGroupInvite): every member allowed.
    await compile("async _acceptGroupInvite(groupId)", {
        GroupStore: p.GroupStore, ContactStore: p.ContactStore, GroupMsgStore: p.GroupMsgStore, console: quiet,
        RnsClient: { ownHash: p.own(), _decideHeldGroupChanges() {}, _requestGroupPeer() {}, _replayHeldGroupArrivals: () => 0, _syncGroupAction: () => false, sendGroupAccept: async () => {},
            _groupSelf: (g) => p.rns._groupSelf(g), groupFormerDistroText: () => null },
        alert: (m) => assert.fail(m),
    })({ render() {}, _groupActionsReady: () => true })(G);
    assert.equal(p.GroupStore.get(G).groupStatus, "active");
    assert.deepEqual([p.ContactStore.allowlisted(B), p.ContactStore.get(B).hidden], [true, true], "allowed, still hidden");

    // Bob posts in the group: still nowhere.
    await p.dm(await lxm(bob, p.own(), "hi group", new Map([[GROUP_FIELDS.GROUP_ID, G]])));
    assert.equal(p.GroupMsgStore.get(G).some((m) => m.content === "hi group"), true);
    assert.deepEqual(chatList(p), [{ name: short(F), preview: "Tap to chat" }], "only Fay, the contact (the group is its own row)");
    assert.deepEqual(offered(p, B), { contacts: false, picker: false });
    assert.deepEqual([contactsScreen(p), groupPicker(p)], [[F.slice(0, 16)], [F]], "Fay is offered, Bob is not");

    // With the filter on, Bob's DM passes (allowed by the accept) and is a
    // conversation, not a contact.
    p.PrivacyFilter.set(true);
    await p.dm(await lxm(bob, p.own(), "psst"));
    assert.deepEqual(p.MsgStore.get(B).map((m) => m.content), ["psst"]);
    assert.equal(p.ContactStore.get(B).hidden, true);
    assert.deepEqual(chatList(p).find((r) => r.name === short(B)), { name: short(B), preview: "psst" });
    assert.deepEqual(offered(p, B), { contacts: false, picker: false });
});

// ── what the user adds ─────────────────────────────────────────────────────

test("Add Contact, New Conversation (a hash, lxmf:// or lxma:// link) and addPeer list a contact, allowlisted, with 'Tap to chat'", async () => {
    const p = await page();
    const [a, b, c, d] = [await Identity.create(), await Identity.create(), await Identity.create(), await Identity.create()];
    const [A, B, C, D] = [a, b, c, d].map(lxmfHash);

    p.ui.state.showAddContact = true;
    p.ui._renderAddContactModal();
    typeAndPress(p.ui.root, "add-hash", A.toUpperCase(), "Add Contact");
    assert.equal(p.ui.state.showAddContact, false, "the modal closes");

    const form = () => { const top = new El("div"), footer = new El("div"); p.ui._renderDirectForm(top, new El("div"), footer); return { top, footer }; };
    for (const link of [`lxma://${B}:${keyHex(b)}`, `lxmf://${C}`]) {
        const f = form();
        f.top.find((e) => e.attrs.id === "nc-direct-hash").fire("input", { target: { value: link } });
        button(f.footer, "Add Contact").fire("click");          // the form's footer holds its button
    }
    p.ui.addPeer(D, keyHex(d));

    for (const X of [A, B, C, D]) {
        const row = p.ContactStore.get(X);
        assert.deepEqual([row.hidden, row.allowlisted], [false, true], X);
        assert.deepEqual(offered(p, X), { contacts: true, picker: true }, X);
    }
    assert.equal(p.ContactStore.get(B).publicKey, keyHex(b), "the lxma:// link's key");
    assert.deepEqual(p.ui.paths.sort(), [A, B, C].sort(), "a path asked for each the user added (addPeer with a key asks none)");
    assert.deepEqual(chatList(p).map((r) => r.preview), ["Tap to chat", "Tap to chat", "Tap to chat", "Tap to chat"],
        "a contact with no message yet: iOS and Android show the chat with an empty preview");
});

test("adding someone the client already holds keeps their conversation and key: the contact shows its last message", async () => {
    const p = await page();
    const stranger = await Identity.create(), S = lxmfHash(stranger);
    await p.dm(await lxm(stranger, p.own(), "remember me?"));
    p.ContactStore.get(S).publicKey = keyHex(stranger);
    p.ui._addContact(S);
    assert.deepEqual([p.ContactStore.isContact(S), p.ContactStore.get(S).publicKey], [true, keyHex(stranger)]);
    assert.deepEqual(chatList(p), [{ name: short(S), preview: "remember me?" }]);
    assert.deepEqual(offered(p, S), { contacts: true, picker: true });
});

test("'Add contact' on a conversation's contact-info sheet makes it a contact; a contact's sheet has none", async () => {
    const p = await page();
    const stranger = await Identity.create(), S = lxmfHash(stranger);
    await p.dm(await lxm(stranger, p.own(), "hi"));
    const sheet = infoSheet(p, S);
    assert.match(sheet.find((e) => e.attrs.id === "ci-add-contact").textContent, /Not in your contacts\./);
    const name = sheet.find((e) => e.attrs.id === "ci-display-name");
    button(sheet, "Add contact").fire("click");
    assert.deepEqual([p.ContactStore.isContact(S), p.ContactStore.allowlisted(S)], [true, true], "listed and allowlisted, as Add Contact does");
    assert.deepEqual(p.ui.paths, [S], "its path asked for");
    assert.deepEqual(offered(p, S), { contacts: true, picker: true });
    assert.equal(sheet.find((e) => e.attrs.id === "ci-add-contact").textContent, "Added to your contacts.", "the button gives way to a line");
    assert.equal(sheet.find((e) => e.attrs.id === "ci-display-name"), name, "the rest of the sheet stays, a typed name with it");
    assert.equal(button(sheet, "Add contact"), null);

    assert.equal(infoSheet(p, S).find((e) => e.attrs.id === "ci-add-contact"), null, "a contact's sheet offers no 'Add contact'");
});

// ── the chat list's rows ───────────────────────────────────────────────────

test("a conversation never shows 'Tap to chat', not even for a message with no text and no attachment; a contact's shows it only with no message", async () => {
    const p = await page();
    const stranger = await Identity.create(), S = lxmfHash(stranger);
    await p.dm(await lxm(stranger, p.own(), ""));
    assert.equal(p.MsgStore.get(S).length, 1, "stored");
    assert.equal(p.MsgStore.preview(S), "", "nothing to preview");
    assert.deepEqual(chatList(p), [{ name: short(S), preview: "" }], "an empty preview, never 'Tap to chat'");

    const friend = await Identity.create(), F = lxmfHash(friend);
    p.ui._addContact(F, keyHex(friend));
    assert.deepEqual(chatList(p).find((r) => r.name === short(F)).preview, "Tap to chat");
    await p.dm(await lxm(friend, p.own(), ""));
    assert.deepEqual(chatList(p).find((r) => r.name === short(F)).preview, "", "a contact with a message: its preview, empty or not");
    assert.equal(chatList(p).some((r) => r.preview === "Tap to chat"), false);
});

test("deleting a conversation that is no contact keeps the hidden row (a group still needs the key); deleting a contact's removes the contact", async () => {
    const p = await page();
    const member = await Identity.create(), M = lxmfHash(member);
    p.ContactStore.keep(M, keyHex(member));
    p.GroupStore.create("Walkers", [M]);           // a group the user created with them,
    p.ContactStore.allow(M);                       // which allows its members
    await p.dm(await lxm(member, p.own(), "a DM"));
    assert.deepEqual(chatNames(p), [short(M)]);
    p.ui._deleteContact(p.ContactStore.get(M));
    assert.deepEqual(p.MsgStore.get(M), [], "the conversation is gone");
    const row = p.ContactStore.get(M);
    assert.deepEqual([row?.hidden, row?.publicKey, row?.allowlisted], [true, keyHex(member), true], "the row stays as it was: the group still allows them");
    assert.deepEqual(chatList(p), [], "and leaves the chat list");

    // "Add contact" then "Delete Conversation" on the same sheet: a contact now.
    await p.dm(await lxm(member, p.own(), "again"));
    const sheet = infoSheet(p, M);
    button(sheet, "Add contact").fire("click");
    button(sheet, "🗑 Delete Conversation").fire("click");
    assert.equal(p.ContactStore.get(M), null, "a contact goes with its conversation, as before");

    const friend = lxmfHash(await Identity.create());
    p.ui._addContact(friend);
    p.ui._deleteContact(p.ContactStore.get(friend));
    assert.equal(p.ContactStore.get(friend), null);
});

test("deleting a stranger's conversation the user replied to takes the reply's allowlisting away: with the filter on their next DM is dropped, as before 6b4141f", async () => {
    for (const pendingGroup of [false, true]) {
        const p = await page();
        const stranger = await Identity.create(), S = lxmfHash(stranger);
        // A group invite still pending lists them: no group the user has
        // joined, so it allows nobody (the group trust rule).
        if (pendingGroup) p.GroupStore.addPending("7".repeat(32), "Pending", lxmfHash(await Identity.create()), [S, p.own()]);
        await p.dm(await lxm(stranger, p.own(), "hello from nowhere"));
        p.ContactStore.updateFromAnnounce(S, { appData: null, publicKey: stranger.publicKey });
        const send = compile("sendMessage(contact, content, attachments = [])", { ContactStore: p.ContactStore, MsgStore: p.MsgStore, console: quiet })({
            _initialized: false, sendingIdentity: () => ({ hash: p.own() }),
        });
        send(p.ContactStore.get(S), "hello back");
        assert.equal(p.ContactStore.allowlisted(S), true, "the reply allowlisted them (sendMessage)");

        button(infoSheet(p, S), "🗑 Delete Conversation").fire("click");
        const row = p.ContactStore.get(S);
        assert.deepEqual([row?.hidden, row?.publicKey, row?.allowlisted], [true, keyHex(stranger), false],
            "the hidden row keeps its key and names, not the allowlisting nothing would show any more");
        assert.deepEqual(chatList(p), []);

        p.PrivacyFilter.set(true);
        await p.dm(await lxm(stranger, p.own(), "after delete, filter on"));
        assert.deepEqual([p.MsgStore.get(S), chatList(p)], [[], []], "dropped by the filter, as when delete removed their contact");
        assert.equal(p.ContactStore.allowlisted(S), false, "and it stays out after a reload");
        assert.equal((await page({ me: p.me, storage: p.storage })).ContactStore.allowlisted(S), false);

        // With the filter off they come back as a conversation again, never a contact.
        p.PrivacyFilter.set(false);
        await p.dm(await lxm(stranger, p.own(), "after delete, filter off"));
        assert.deepEqual(chatList(p), [{ name: short(S), preview: "after delete, filter off" }]);
        assert.deepEqual([p.ContactStore.isContact(S), offered(p, S)], [false, { contacts: false, picker: false }]);
    }
});

/** The selectors style.css styles a .field-hint with (descendant selectors of classes only). */
const hintSelectors = [...readFileSync(new URL("./style.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "")
    .matchAll(/([^{}]+)\{[^{}]*\}/g)].flatMap((m) => m[1].split(",")).map((s) => s.trim())
    .filter((s) => /\.field-hint$/.test(s) && /^[\w\-.\s]+$/.test(s));
/** Whether `el` (with its ancestors) matches a descendant selector of class compounds. */
function cssMatches(el, selector) {
    const parts = selector.split(/\s+/).map((p) => p.split(".").filter(Boolean));
    const has = (e, classes) => classes.every((c) => e.className.split(" ").includes(c));
    if (!has(el, parts.at(-1))) return false;
    let i = parts.length - 2;
    for (let e = el.parent; e && i >= 0; e = e.parent) if (has(e, parts[i])) i--;
    return i < 0;
}

test("the sheet's 'Not in your contacts.' and 'Added to your contacts.' are styled hints: each matches a style.css rule for .field-hint", async () => {
    assert.ok(hintSelectors.includes(".settings-field .field-hint"), `style.css styles .field-hint: ${hintSelectors}`);
    const p = await page();
    const S = lxmfHash(await Identity.create());
    p.ContactStore.keep(S);
    const sheet = infoSheet(p, S);
    const hints = (root) => root.all(classed("field-hint"));
    const lines = () => hints(sheet.find((e) => e.attrs.id === "ci-add-contact"));
    assert.deepEqual(lines().map((e) => e.textContent), ["Not in your contacts."]);
    button(sheet, "Add contact").fire("click");
    assert.deepEqual(lines().map((e) => e.textContent), ["Added to your contacts."]);
    assert.ok(classed("settings-section")(sheet.find((e) => e.attrs.id === "ci-add-contact")), "in its own section, not flush against Save");
    for (const hint of hints(sheet)) {
        assert.ok(hintSelectors.some((s) => cssMatches(hint, s)), `"${hint.textContent}" matches no .field-hint rule (${hintSelectors.join(" | ")})`);
    }
});

// ── no clean-up ────────────────────────────────────────────────────────────

test("no clean-up: a row an older build stored without the hidden key stays a contact, 'Tap to chat' and all; a post from it changes nothing", async () => {
    const storage = memoryStorage();
    const poster = await Identity.create(), P = lxmfHash(poster);
    // As 7af5969 stored a channel poster it listed by itself.
    storage.sSet("contacts_v2", [{ destHash: P, displayName: `?${P.slice(0, 8)}`, publicKey: null, nameCustomized: false,
        addedAt: 1, lastSeen: 1, reachable: null, isDistro: false }]);
    const p = await page({ storage });
    assert.equal("hidden" in p.ContactStore.get(P), false, "nothing writes the flag in");
    assert.deepEqual(chatList(p), [{ name: short(P), preview: "Tap to chat" }]);
    assert.deepEqual(offered(p, P), { contacts: true, picker: true });
    assert.equal(await channelOf(p)((await channelLxmPack(CHANNEL, poster, "still here", DN.nameState("Pseud"))).wire), true);
    assert.deepEqual([p.ContactStore.isContact(P), chatList(p).length], [true, 1], "keep() leaves a contact a contact");
});

// ── an announce opens no chat ──────────────────────────────────────────────

test("an announce moves no chat: a contact with no message stays where the user made it, dated so; an older build's listed poster too", async () => {
    const storage = memoryStorage();
    const poster = await Identity.create(), P = lxmfHash(poster);
    // As 7af5969 stored a channel poster it listed by itself, at 1000 ms.
    storage.sSet("contacts_v2", [{ destHash: P, displayName: `?${P.slice(0, 8)}`, publicKey: null, nameCustomized: false,
        addedAt: 1000, lastSeen: 1000, reachable: null, isDistro: false }]);
    const p = await page({ storage });
    const sender = await Identity.create(), S = lxmfHash(sender);
    await p.dm(await lxm(sender, p.own(), "an hour ago"));
    // A channel poster's hidden row, made long ago, that the user adds now.
    const member = await Identity.create(), M = lxmfHash(member);
    assert.equal(await channelOf(p)((await channelLxmPack(CHANNEL, member, "hello", DN.nameState("Mo"))).wire), true);
    p.ContactStore.get(M).addedAt = 2000;
    const friend = await Identity.create(), F = lxmfHash(friend);
    const before = Date.now();
    p.ui.addPeer(F, keyHex(friend));
    p.ui.addPeer(M);

    const rows = () => p.ui._buildSidebarContent().all(classed("contact-item")).map((e) => ({
        name: e.find(classed("contact-name")).textContent,
        time: e.find(classed("contact-time")).textContent,
        preview: e.find(classed("contact-preview"))?.textContent ?? null,
    }));
    const placed = rows();
    assert.deepEqual(placed.map((r) => r.preview), ["Tap to chat", "Tap to chat", "an hour ago", "Tap to chat"]);
    assert.deepEqual([placed.slice(0, 2).map((r) => r.name).sort(), placed[2].name, placed[3].name],
        [[short(F), short(M)].sort(), short(S), short(P)],
        "the two contacts added now first (the same millisecond, either order), then the conversation, then the old build's row");
    assert.ok(placed.slice(0, 2).every((r) => Number(r.time) >= before), "a contact is dated when the user added it");
    assert.equal(placed[3].time, "1000", "the old build's row by when it was made");

    for (const [identity, hash] of [[poster, P], [friend, F], [member, M], [sender, S], [poster, P]]) {
        p.ContactStore.updateFromAnnounce(hash, { appData: null, publicKey: identity.publicKey });
    }
    assert.ok(p.ContactStore.get(P).lastSeen > 1000, "the announces were heard");
    assert.deepEqual(rows(), placed, "and moved no row and dated none anew");
});

// ── the source: one way in ─────────────────────────────────────────────────

test("a contact is made only by the user: ContactStore.add has one caller, _addContact, and only the user's acts call that", () => {
    const occurrences = (text, needle) => text.split(needle).length - 1;
    assert.equal(occurrences(app, "ContactStore.add("), 1, "one call of ContactStore.add in app.js");
    assert.equal(occurrences(methodBody("_addContact(destHash, publicKey = null)"), "ContactStore.add("), 1, "... in _addContact");

    // The user's acts: Add Contact, New Conversation, the contact-info
    // sheet's "Add contact", and RetichatTest.addPeer standing in for them.
    const explicit = ["_renderAddContactModal()", "_renderDirectForm(top, scroll, footer)", "_renderContactInfoModal()", "addPeer(destHash, publicKeyHex)"];
    const calls = /\b(?:this|App)\._addContact\(/g;
    const inExplicit = explicit.map((s) => (methodBody(s).match(calls) ?? []).length);
    assert.ok(inExplicit.every((n) => n === 1), `each calls it once: ${inExplicit}`);
    assert.equal((app.match(calls) ?? []).length, inExplicit.reduce((a, b) => a + b), "and nothing else does");

    // Inside the store, only add() stores a row unhidden; nothing anywhere
    // writes the flag but _row.
    const store = objectLiteral("ContactStore");
    assert.deepEqual([...store.matchAll(/this\._put\(([^)]*)\)/g)].map((m) => m[1]),
        ["destHash, isDistro, publicKey, false", "destHash, false, publicKey, true, nameOnly"], "add() and keep()");
    assert.doesNotMatch(app, /\.hidden\s*=(?!=)/, "no assignment to a row's flag");
    assert.doesNotMatch(app, /\bhidden:\s*(?:false|0|null)\b/, "no row literal written unhidden");

    // The surfaces: the chat list shows chats(), the two that offer contacts listed().
    assert.match(methodBody("_buildSidebarContent()"), /ContactStore\.chats\(\(hash\) => MsgStore\.get\(hash\)\.length > 0\)/);
    for (const s of ["_renderDirectForm(top, scroll, footer)", "_renderGroupForm(top, scroll, footer)"]) {
        assert.match(methodBody(s), /const contacts = ContactStore\.listed\(\);/, s);
    }
});
