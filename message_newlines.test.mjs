/**
 * A MESSAGE'S LINE BREAKS (James, 2026-10-02: "It looks like the web chat
 * strips out newline characters ... lets correct that").
 *
 * The text kept its line breaks all the way: composer, send paths, LXMF and
 * channel packing, unpacking, the stores. Two places lost them:
 *   - the bubble put the text in .msg-bubble as a bare text node, under
 *     white-space: normal, so each line break was drawn as a space;
 *   - on a phone the return key sent the message, and a phone's keyboard
 *     has no Shift+Return, so no line break could be typed.
 * Now the bubble's text is a .msg-text element (white-space: pre-wrap) and
 * on a touch-first device the return key breaks the line (lib/message_text.js).
 *
 * This file pins each link of the chain under Node: the display rule, the
 * Enter rule, the bubble, the composers, the send paths, the codecs (lib/lxmf,
 * lib/rfed_channel.js), the receive handlers (connect()'s handling of a
 * lib/lxmf `message` event for DMs: _recordOf, then _takeLxmfMessage;
 * _handleGroupMessage and its relay; _handleChannelPacket; _handleDistroBlob;
 * cut out of app.js and run over lib/lxmf's real client, the codecs and the
 * stores), the stylesheet.
 * message_newlines_page.test.mjs checks the drawn result in Chromium
 * (`npm run test:full`).
 *
 * Run: node --test message_newlines.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { bubbleText, enterSends, TOUCH_FIRST } from "./lib/message_text.js";
import { UNCONFIRMED } from "./lib/unconfirmed.js";
import { clean as cleanDisplayName } from "./lib/display_name.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { concat, fromHex, utf8 } from "./lib/reticulum/bytes.js";
import { packMessage, readMessage } from "./lib/lxmf/index.js";
import { messageRecord } from "./lib/retichat_message.js";
import { channelLxmPack, channelLxmUnpack } from "./lib/rfed_channel.js";
import * as DN from "./lib/display_name.js";
import { ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { ChannelPublishes } from "./lib/channel_publish.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { Medium, addClient } from "./lxmf-tests/helpers.js";
import {
    app, appImports, build, compile, constValue, fn, install, installGroupSelf, installMethods, memoryStorage, messageHandler, methodBody,
    RECORD_METHODS, recordEnv,
    failOnSilentThrows,
} from "./test_app_source.mjs";
import { GROUP_FIELDS, Identity, lxm, lxmfHash, recordOf } from "./test_group_net.mjs";

failOnSilentThrows();

/** Every name app.js imports, as the page binds it: the ground of the
 *  environments below that compile code using many of them. */
const IMPORTS = await appImports();

const MULTI = "line one\nline two\r\nline three";

// ── the display rule ────────────────────────────────────────────────────────

test("bubbleText keeps every line break and the first line's indentation, reads CR LF and a lone CR as one break each, and leaves out only the blank lines before the text and the white space after it", () => {
    assert.equal(bubbleText("a\nb"), "a\nb");
    assert.equal(bubbleText(MULTI), "line one\nline two\nline three");
    assert.equal(bubbleText("a\rb"), "a\nb", "a lone CR (classic Mac) is a break, not a space");
    assert.equal(bubbleText("a\n\n\nb"), "a\n\n\nb", "blank lines inside are kept");
    assert.equal(bubbleText("a  \tb"), "a  \tb", "spaces inside are kept");
    assert.equal(bubbleText("    def f():\n        return 1"), "    def f():\n        return 1",
        "the first line keeps its indentation, so indented text keeps its shape");
    assert.equal(bubbleText("\n \t\r\n  a\nb  \n\n"), "  a\nb", "blank lines before the text and white space after it are not shown");
    assert.equal(bubbleText(" \r\n\t"), "");
    assert.equal(bubbleText("\t \n \r \n"), "");
    assert.equal(bubbleText(""), "");
    assert.equal(bubbleText(null), "");
    assert.equal(bubbleText(undefined), "");
});

// ── the Enter rule ──────────────────────────────────────────────────────────

test("enterSends: with a keyboard Enter sends and Shift+Enter breaks the line; on a touch-first device the return key always breaks it; an IME's Enter never sends", () => {
    const key = (over) => ({ key: "Enter", shiftKey: false, isComposing: false, ...over });
    assert.equal(enterSends(key(), false), true);
    assert.equal(enterSends(key({ shiftKey: true }), false), false);
    assert.equal(enterSends(key({ isComposing: true }), false), false);
    assert.equal(enterSends(key(), true), false, "a phone's return key breaks the line");
    assert.equal(enterSends(key({ shiftKey: true }), true), false);
    assert.equal(enterSends(key({ key: "a" }), false), false);
    assert.equal(TOUCH_FIRST, "(hover: none) and (pointer: coarse)");
});

// ── the bubble, over a small fake DOM ───────────────────────────────────────

class El {
    constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.style = {}; this.className = ""; }
    appendChild(c) { this.children.push(c); return c; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    addEventListener() {}
    get textContent() { return this.children.map((c) => c.textContent ?? "").join(""); }
    all(test) {
        const out = [];
        const walk = (n) => { for (const c of n.children ?? []) if (c instanceof El) { if (test(c)) out.push(c); walk(c); } };
        walk(this);
        return out;
    }
}
const document = { createElement: (tag) => new El(tag), createTextNode: (text) => ({ textContent: text }) };
const h = fn("h", "tag, a={}, ...kids", { document });
const byClass = (root, name) => root.all((e) => e.className.split(" ").includes(name));

function bubbles() {
    const self = {
        _statusIcon: () => "●",
        _buildAttachments: () => null,
    };
    return install(self, {
        h, bubbleText, fmtTime: () => "12:00", RnsClient: { _sendTransfers: { progressOf: () => null } }, UNCONFIRMED,
    }, ["_buildMsgBubble(m, sender = null)", "_buildSenderLabel(sender)", "_buildProgressBar(progress)",
        "_buildMessageActions(m, text)", "_reactable(m)", "_buildReactionMarks(m)"]);
}

test("the bubble holds the text in a .msg-text element of its own, line breaks in it, between the sender label and the meta line; the record is not touched", () => {
    const app = bubbles();
    const m = { id: "m1", dir: "in", content: MULTI, timestamp: 0, status: "delivered" };
    const row = app._buildMsgBubble(m, { label: "Alice", secondary: null });
    const [bubble] = byClass(row, "msg-bubble");
    assert.deepEqual(bubble.children.map((c) => c.className), ["msg-sender", "msg-text", "msg-meta"],
        "the text is an element, never a bare text node in the bubble");
    const [text] = byClass(row, "msg-text");
    assert.equal(text.tagName, "DIV");
    assert.equal(text.textContent, "line one\nline two\nline three");
    assert.equal(m.content, MULTI, "the stored text is not rewritten");

    const own = app._buildMsgBubble({ id: "m2", dir: "out", content: "a\nb", timestamp: 0, status: "sent" });
    assert.equal(byClass(own, "msg-text")[0].textContent, "a\nb");
});

test("a message with no text (a captionless attachment, or only white space) has no .msg-text", () => {
    const app = bubbles();
    for (const content of ["", " \n\r\n ", undefined]) {
        const row = app._buildMsgBubble({ id: "m", dir: "in", content, timestamp: 0 });
        assert.equal(byClass(row, "msg-text").length, 0, JSON.stringify(content));
        assert.equal(byClass(row, "msg-meta").length, 1);
    }
});

test("the bubble builder shows the text through bubbleText in .msg-text, never as a bare text node; the DM, group and channel views build their bubbles with it", () => {
    // DM, group, channel, the in-place append and the repaint all call it.
    const builders = app.match(/this\._buildMsgBubble\(/g) ?? [];
    assert.ok(builders.length >= 5, `found ${builders.length}`);
    const body = methodBody("_buildMsgBubble(m, sender = null)");
    assert.match(body, /const text = bubbleText\(m\.content\);/);
    assert.match(body, /h\("div", \{ className: "msg-text" \}, text\)/);
    assert.doesNotMatch(body, /^\s*m\.content,\s*$/m, "no bare text node");
});

// ── the composers ───────────────────────────────────────────────────────────

test("every composer's keydown goes through _composerKeydown, and nothing else sends on Enter", () => {
    const composers = app.match(/id: "composer-input"/g) ?? [];
    const wired = app.match(/onKeydown: \(e\) => this\._composerKeydown\(e\)/g) ?? [];
    assert.equal(composers.length, 3, "DM, group and channel");
    assert.equal(wired.length, composers.length, "each composer textarea uses the shared rule");
    assert.doesNotMatch(app, /e\.key === "Enter" && !e\.shiftKey\) \{ e\.preventDefault\(\); this\.sendMessage\(\)/,
        "no composer keeps its own Enter rule");
});

test("_composerKeydown: Enter sends on a desktop; Shift+Enter, a phone's return key and an IME's Enter leave the line break to the textarea", () => {
    let coarse = false;
    const window = { matchMedia: (q) => ({ matches: q === TOUCH_FIRST && coarse }) };
    const sent = [];
    const self = { sendMessage: () => sent.push(1) };
    install(self, { window, enterSends, TOUCH_FIRST }, ["_composerKeydown(e)"]);
    const press = (over) => {
        const e = { key: "Enter", shiftKey: false, isComposing: false, prevented: false, ...over };
        e.preventDefault = () => { e.prevented = true; };
        self._composerKeydown(e);
        return e.prevented;
    };
    assert.equal(press(), true); assert.equal(sent.length, 1);
    assert.equal(press({ shiftKey: true }), false); assert.equal(sent.length, 1);
    assert.equal(press({ isComposing: true }), false); assert.equal(sent.length, 1);
    coarse = true;
    assert.equal(press(), false, "a phone: the return key breaks the line"); assert.equal(sent.length, 1);
    // A browser without matchMedia is treated as having a keyboard.
    const bare = { sendMessage: () => sent.push(2) };
    install(bare, { window: {}, enterSends, TOUCH_FIRST }, ["_composerKeydown(e)"]);
    const e = { key: "Enter", shiftKey: false, isComposing: false, preventDefault() {} };
    bare._composerKeydown(e);
    assert.deepEqual(sent, [1, 2]);
});

// ── App.sendMessage: the composer's text, line breaks inside it, to each send path ──

function sendFrom(value, kind) {
    const calls = [];
    const ta = { value, style: {} };
    const pending = () => ({ catch() {} });
    const env = {
        document: { getElementById: (id) => (id === "composer-input" ? ta : null) },
        requestAnimationFrame: () => {},
        alert: (m) => { throw new Error(m); },
        console,
        GROUP_ATTACHMENT_REFUSAL: "no",
        GroupStore: { isGroupChat: () => kind === "group", get: (id) => ({ groupId: id }) },
        ChannelStore: { get: () => (kind === "channel" ? { channelName: "c" } : null) },
        ContactStore: { get: () => ({ destHash: "d" }) },
        RnsClient: {
            attachmentRefusal: () => null,
            _groupSigner: (group) => (group ? { hash: "s" } : null),          // a group this device signs for
            sendMessage: (c, content) => calls.push(["dm", content]),
            sendGroupMessage: (g, content) => { calls.push(["group", content]); return pending(); },
            sendChannelMessage: (c, content) => { calls.push(["channel", content]); return pending(); },
        },
    };
    const self = {
        state: { activeHash: "chat" }, _pendingAttachments: new Map(),
        _syncOpenChatMessages() {}, _refreshSidebar() {}, _scrollChatBottom() {}, _composerNotice() {}, _renderComposerTray() {},
    };
    install(self, env, ["sendMessage()"]);
    self.sendMessage();
    return { calls, ta };
}

test("the composer's text goes to the DM, group and channel send paths with its line breaks, trimmed at both ends only", () => {
    for (const kind of ["dm", "group", "channel"]) {
        const { calls, ta } = sendFrom("\n  first line\n\nthird line\r\nfourth  \n", kind);
        assert.deepEqual(calls, [[kind, "first line\n\nthird line\r\nfourth"]], kind);
        assert.equal(ta.value, "", `${kind}: the composer is cleared`);
    }
});

// ── the codecs: what is sent is what is received ────────────────────────────

const TEXT = "first\nsecond\r\n\nfourth\twith tab\n";

test("LXMF (DM, group envelope): the content's line breaks survive pack and unpack byte for byte", async () => {
    const alice = await Identity.create(), bob = await Identity.create();
    // lib/lxmf packMessage, then readMessage and validityOf under alice's
    // key, as the app records what it receives (lib/retichat_message.js).
    const back = await recordOf(await lxm(alice, bob, TEXT), alice);
    assert.equal(back.content.toString(), TEXT);
    assert.equal(back.signatureValidated, true);
});

test("the distro path (lib/lxmf readMessage) and the msgpack UTF-8 guard keep a multi-line text as it came", async () => {
    // The guard is lib/reticulum's decoder (an invalid str reads as ''):
    // valid text reads back as it came.
    const payload = msgpack.encode([1700000000, new Uint8Array(0), utf8(TEXT), new Map()]);
    assert.equal(Buffer.from(msgpack.decode(payload)[2]).toString(), TEXT, "valid text: read as it came, untouched");
    const asStr = msgpack.encode([1700000000, "", "ünï\ncödé\r\n", new Map()]);
    assert.equal(msgpack.decode(asStr)[2], "ünï\ncödé\r\n", "a str with line breaks and non-ASCII is valid UTF-8 and kept");
    // A packing with that payload (destination | source | signature | payload).
    const message = await readMessage(concat(new Uint8Array(96), payload));
    assert.equal(messageRecord({ message }).content.toString(), TEXT, "as app.js _handleDistroBlob reads it (readMessage, then the record)");
    // A content written as a msgpack str is read as the text it holds
    // (LXMF_BEHAVIOUR.md §5.4 as of 73bc69d), its line breaks kept.
    const fromStr = await readMessage(concat(new Uint8Array(96), asStr));
    assert.ok(fromStr, "a str content is a message");
    assert.equal(messageRecord({ message: fromStr }).content.toString(), "ünï\ncödé\r\n", "a str content, as the distro path reads it");
});

test("a channel post's line breaks survive channelLxmPack and channelLxmUnpack", async () => {
    const sender = await Identity.create();
    const { wire } = await channelLxmPack("newlines", sender, TEXT);
    const post = await channelLxmUnpack("newlines", wire);
    assert.ok(post, "unpacked");
    assert.equal(post.content, TEXT);
});

test("display-name cleaning still makes a name one line, and is never given message content", () => {
    assert.equal(cleanDisplayName("Ann\nMarie"), "Ann Marie", "names stay one line (DISPLAY_NAMES.md §3 rule 2)");
    // Every cleaner call in app.js is on a name source, never on a message's content.
    const calls = app.match(/clean(?:Display|Announce)Name\(([^)]*)\)/g) ?? [];
    assert.ok(calls.length > 0);
    for (const c of calls) assert.doesNotMatch(c, /content/, c);
});

// ── the receive handlers: what arrives is what is stored, and drawn ─────────
//
// The handlers run as shipped (cut out of app.js), fed the bytes a sender
// packs, over lib/lxmf's real client, the codecs and the stores. RX is what
// an Android or another LXMF client sends untrimmed: an indented first line,
// a CR LF, a blank line, a tab and a trailing line break. It is stored byte
// for byte (also once the store is read back from storage, as after a
// reload), and the bubble draws it through bubbleText.

const RX = "  indented first\nsecond\r\n\n    fourth\twith tab\n";
const RX_SHOWN = "  indented first\nsecond\n\n    fourth\twith tab";
const quiet = { log() {}, warn() {}, error() {} };
const Harness = { recordInbound() {}, event() {}, error() {} };
const hex = (identity) => lxmfHash(identity);

/** A signed LXMF message `from` sends to `toHash`, in its full packing
 *  (destination | source | signature | payload; lib/lxmf packMessage). */
const packedFrom = (from, toHash, content, fields = new Map()) => lxm(from, toHash, content, fields);

/** The page's stores over memory, and `reread(name)`: the same store built
 *  afresh over the same storage, as a reload builds it. */
function stores() {
    const storage = memoryStorage();
    const ContactStore = build("ContactStore", {
        ...IMPORTS, sGet: storage.sGet, sSet: storage.sSet, Date, PeerRatchets: { rowAdded() {} },
    });
    ContactStore.init();
    const make = (name) => build(name, { sGet: storage.sGet, sSet: storage.sSet, Harness, Date });
    return {
        storage, ContactStore, reread: make,
        MsgStore: make("MsgStore"), GroupMsgStore: make("GroupMsgStore"), ChannelMsgStore: make("ChannelMsgStore"),
    };
}

/** The record as stored, as read back after a reload, and as its bubble shows it. */
function assertKept(s, storeName, key, what) {
    const [rec] = s[storeName].get(key);
    assert.ok(rec, `${what}: stored`);
    assert.equal(rec.content, RX, `${what}: stored byte for byte`);
    assert.equal(s.reread(storeName).get(key)[0].content, RX, `${what}: and after a reload`);
    const row = bubbles()._buildMsgBubble(rec, rec.dir === "in" ? { label: "Bob", secondary: null } : null);
    assert.equal(byClass(row, "msg-text")[0].textContent, RX_SHOWN, `${what}: the bubble shows every line`);
}

/** A recipient as connect() builds it: lib/lxmf's client on its own
 *  endpoint of a medium in memory (lxmf-tests/helpers.js), each message it
 *  hands over taken as connect() takes it, one after another (the shipped
 *  _recordOf, then _takeLxmfMessage: test_app_source's messageHandler), and
 *  the shipped _handleGroupMessage and _performGroupRelay behind that.
 *  `taken` holds the records, in order; `settle()` waits for lib/lxmf, the
 *  medium and the handler. */
async function recipient({ groups = new Map(), relayed = [] } = {}) {
    const me = await Identity.create();
    const s = stores();
    const medium = new Medium();
    const side = await addClient(medium, "this device", { identity: me });
    const self = {
        _onMsg: [], _pendingTickets: new Map(), ownHash: hex(me), _handleDistroIdentityTransfer() {},
        _fanoutGroupEnvelope: async (targets, content, fields) => { relayed.push({ targets, content, fields }); return { fulfilled: targets.length, total: targets.length, methods: [] }; },
        _sendGroupEnvelope: async () => ({ method: "direct" }),
    };
    const GroupStore = { getAll: () => [...groups.values()], get: (id) => groups.get(id) ?? null, memberStatus: () => undefined,
        isClosed: () => false, heldChanges: () => [], _save() {} };
    installGroupSelf(self, { GroupStore, own: hex(me), me });
    install(self, {
        GroupStore,
        GroupMsgStore: s.GroupMsgStore, ContactStore: s.ContactStore, console: quiet, Date, Buffer, sentTimeMs,
        ownLxmfDestinationHash: () => hex(me),
        // The group rule is not what this tests (privacy_filter.test.mjs pins it).
        PrivacyFilter: { groupAccepts: () => true, groupMember: (group, src) => src },
    }, ["_handleGroupMessage(lxmfMsg, srcHash, content, groupInfo, arrival = null)",
        "async _performGroupRelay(group, content, originalSender, alreadySeen, requester, carried = null)"]);
    const handle = messageHandler({
        Harness, console: quiet, RnsClient: { ownHash: hex(me) }, ContactStore: s.ContactStore, MsgStore: s.MsgStore,
    })(self);
    const taken = [];
    const errors = [];
    let chain = Promise.resolve();
    side.client.on("message", (event) => {
        chain = chain.then(() => handle(event)).then((record) => { taken.push(record); }, (e) => { errors.push(e); });
    });
    async function settle() {
        for (let i = 0; i < 1000; i++) {
            const before = chain;
            await new Promise((resolve) => setImmediate(resolve));
            await medium.settle();
            await chain;
            if (before === chain) {
                if (errors.length) throw errors.shift();
                return;
            }
        }
        throw new Error("the recipient did not settle");
    }
    return {
        ...s, me, myHash: hex(me), medium, client: side.client, taken, settle,
        /** An opportunistic packet's plaintext, handed to lib/lxmf's
         *  lxmf.delivery destination as the endpoint hands it on. */
        async packet(packed) {
            side.client.delivery.emit("packet", { plaintext: Uint8Array.from(packed.subarray(16)), hops: 1, prove: async () => {} });
            await settle();
        },
    };
}

test("a DM's line breaks, indentation and CR LF are stored as they came, opportunistic or over a link, and drawn line by line", async () => {
    const r = await recipient();
    const bob = await Identity.create();
    await r.packet(await packedFrom(bob, r.myHash, RX));
    assert.deepEqual(r.taken.map((m) => m.method), ["opportunistic"], "(fixture) it came as an opportunistic packet");
    assertKept(r, "MsgStore", hex(bob), "opportunistic");

    // Over a link: bob's own lib/lxmf client, on the same medium, opens the
    // delivery link to this device and sends the message on it, one link packet.
    const r2 = await recipient();
    const sender = await addClient(r2.medium, "bob", { identity: bob });
    await sender.endpoint.remember({ publicKey: r2.me.publicKey, name: "lxmf.delivery" });
    const message = await packMessage({
        source: bob, destinationHash: fromHex(r2.myHash), sourceHash: fromHex(hex(bob)), timestamp: Date.now() / 1000, content: RX,
    });
    sender.client.send(message, { method: "direct" });
    await r2.medium.advance(1);
    await r2.settle();
    assert.deepEqual(r2.taken.map((m) => m.method), ["direct"], "(fixture) it came on the link");
    assertKept(r2, "MsgStore", hex(bob), "a link packet");
});

test("a group message's line breaks are stored as they came and drawn line by line; a relay request hands them on unchanged", async () => {
    const bob = await Identity.create(), carol = await Identity.create();
    const G = "9".repeat(32);
    const relayed = [];
    const groups = new Map([[G, { groupId: G, groupName: "G", groupStatus: "active", lastActivity: 0,
        members: new Map([[hex(bob), "accepted"], [hex(carol), "accepted"]]) }]]);
    const r = await recipient({ groups, relayed });
    await r.packet(await packedFrom(bob, r.myHash, RX, new Map([[GROUP_FIELDS.GROUP_ID, G]])));
    assertKept(r, "GroupMsgStore", G, "a group message");

    await r.packet(await packedFrom(bob, r.myHash, RX, new Map([[GROUP_FIELDS.GROUP_ID, G], [GROUP_FIELDS.GROUP_ACTION, "relay_req"]])));
    assert.deepEqual(relayed.map(({ targets, content }) => ({ targets, content })), [{ targets: [hex(carol)], content: RX }],
        "relayed to the member the requester could not reach, byte for byte");
    assert.equal(r.GroupMsgStore.get(G).length, 1, "a relay request is not itself a message here");
});

test("a channel post's line breaks are stored as they came and drawn line by line", async () => {
    const me = await Identity.create(), carol = await Identity.create();
    const s = stores();
    const CHANNEL = "public.newlines";
    const names = { get: s.storage.sGet, set: s.storage.sSet };
    const handlePost = compile("async _handleChannelPacket(packetData)", {
        ...IMPORTS, Buffer, DistroManager: { has: false }, Harness, console: quiet, channelLxmUnpack, ContactStore: s.ContactStore,
        ChannelStore: { getByHash: () => ({ channelName: CHANNEL }), touch() {} },
        ChannelMsgStore: s.ChannelMsgStore, ownLxmfDestinationHash: () => hex(me), sentTimeMs, OwnNames: { channel: null },
        ChannelSenderNamesStore: new ChannelSenderNames(names), ChannelPostNamesStore: new ChannelPostNames(names),
    })(installMethods({ _channelPublishes: new ChannelPublishes(), _onMsg: [], channelOnScreen: () => null },
        { ...recordEnv(), ContactStore: s.ContactStore }, RECORD_METHODS));
    assert.equal(await handlePost((await channelLxmPack(CHANNEL, carol, RX, DN.ABSENT)).wire), true);
    assertKept(s, "ChannelMsgStore", CHANNEL, "a channel post");
});

test("a message for this device's distro, and a sibling device's sent-copy, keep their line breaks", async () => {
    const device = await Identity.create(), distro = await Identity.create(), dave = await Identity.create();
    const s = stores();
    const D = hex(distro);
    // The distro path as shipped: _handleDistroBlob, _handleDistroBlobNow,
    // and the record it keeps of what it reads (RECORD_METHODS: _recordOfRead,
    // under the keys an endpoint would hold; none here).
    const self = { ownHash: hex(device), _pendingTickets: new Map(), _onMsg: [], _learnDistroSibling() {}, _distroBlobs: Promise.resolve() };
    installMethods(self, {
        ...IMPORTS, ...recordEnv(),
        DistroManager: { identity: distro, lxmfDeliveryHash: D },
        Buffer, DistroSeen: build("DistroSeen", { sGet: s.storage.sGet, sSet: s.storage.sSet }), Harness,
        ContactStore: s.ContactStore, MsgStore: s.MsgStore, ownLxmfDestinationHash: () => hex(device), console: quiet,
        DISTRO_ATTACHMENT_PLACEHOLDER: constValue("DISTRO_ATTACHMENT_PLACEHOLDER"), sentTimeMs,
    }, [...RECORD_METHODS, "_handleDistroBlob(distroHash, blob)", "async _handleDistroBlobNow(distroHash, blob)"]);
    const handleBlob = (distroHash, blob) => self._handleDistroBlob(distroHash, blob);
    const blob = async (packed) => Buffer.concat([Buffer.from(D, "hex"), await distro.encrypt(Uint8Array.from(packed.subarray(16)))]);

    assert.equal(await handleBlob(null, await blob(await packedFrom(dave, D, RX))), true);
    assertKept(s, "MsgStore", hex(dave), "a distro message");

    const R = "0123456789abcdef0123456789abcdef";
    const sentCopy = new Map([[0xFB, "rfed.distro.sent"], [0xFC, R], [0xFD, "fedcba9876543210fedcba9876543210"]]);
    assert.equal(await handleBlob(null, await blob(await packedFrom(distro, D, RX, sentCopy))), true);
    assert.equal(s.MsgStore.get(R)[0].dir, "out");
    assertKept(s, "MsgStore", R, "a sibling's sent-copy");
});

// ── the stylesheet ──────────────────────────────────────────────────────────

const css = readFileSync(new URL("./style.css", import.meta.url), "utf8");
/** The declarations of the rule whose selector is exactly `selector`. */
function rule(selector) {
    const at = css.search(new RegExp(`(^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{`));
    assert.notEqual(at, -1, `${selector} is missing from style.css`);
    const open = css.indexOf("{", at);
    return css.slice(open + 1, css.indexOf("}", open));
}

test("style.css: .msg-text keeps line breaks and wraps a long word; the chat-list preview stays one line", () => {
    assert.match(rule(".msg-text"), /white-space:\s*pre-wrap;/);
    assert.match(rule(".msg-text"), /overflow-wrap:\s*anywhere;/);
    assert.match(rule(".contact-preview"), /white-space:\s*nowrap;/, "a preview's line breaks are drawn as spaces, on one line");
    assert.match(rule(".contact-preview"), /text-overflow:\s*ellipsis;/);
    assert.doesNotMatch(rule(".msg-bubble"), /white-space/, "the bubble's other parts (sender, attachments, meta) keep the default");
});
