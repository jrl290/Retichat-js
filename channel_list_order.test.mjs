/**
 * A CHANNEL GOES TO THE TOP OF THE CHAT LIST ONLY WHEN IT IS ACTIVE — James,
 * 2026-11-03: "I want the Channel chat to be open and a message be sent or
 * received before moving it to the top of the chat list", and the posts a
 * channel loads on opening count ("Yes, missed posts count"). Opening a
 * channel moves nothing by itself; a post that comes in while it is not open
 * leaves it in its place. ChannelStore's lastActivity places a channel in the
 * list and ChannelStore.touch sets it: on a post sent from the channel, and on
 * one that came in while it was open. Its row is still dated by its latest
 * post.
 *
 * These run the shipped _handleChannelPacket over a real post
 * (lib/rfed_channel.js, on lib/reticulum's Identity) and the shipped
 * _buildSidebarContent, cut out of app.js (test_app_source.mjs), and pin
 * where touch is called.
 *
 * Run: node --test channel_list_order.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Identity } from "./lib/reticulum/index.js";
import { addressHexOf } from "./lib/hashes.js";
import { channelLxmPack, channelLxmUnpack } from "./lib/rfed_channel.js";
import * as DN from "./lib/display_name.js";
import { ChannelPostNames, ChannelSenderNames } from "./lib/name_ledger.js";
import { ChannelPublishes } from "./lib/channel_publish.js";
import { lastMessageTime, sentTimeMs } from "./lib/day_markers.js";
import { app, build, compile, install, memoryStorage, methodBody, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const quiet = { log() {}, warn() {}, error() {} };
const Harness = { recordInbound() {}, event() {}, error() {} };
const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
const CHANNEL = "public.order";

/** The shipped post handler on a page whose open channel is `onScreen` (a
 *  name, or null for none), over the real ChannelMsgStore; `touched` lists
 *  each ChannelStore.touch. RnsClient.channelOnScreen(name) says whether
 *  channel `name` is open on a screen: App._wire's answer in a page that runs
 *  the session, the shared worker's (any tab shows it) in the worker
 *  (LXMF_BEHAVIOUR.md §11.1; page_resume.test.mjs pins both). */
async function page(onScreen) {
    const storage = memoryStorage();
    const ContactStore = build("ContactStore", {
        sGet: storage.sGet, sSet: storage.sSet, Date,
        migrateContact: DN.migrateContact, contactName: DN.contactName, shortHash: DN.shortHash,
        cleanDisplayName: DN.clean, acceptMessageNameAt: DN.acceptMessageNameAt,
        PeerRatchets: { rowAdded() {} },
    });
    ContactStore.init();
    const ChannelMsgStore = build("ChannelMsgStore", { sGet: storage.sGet, sSet: storage.sSet, Date });
    const names = { get: storage.sGet, set: storage.sSet };
    const touched = [];
    const me = await Identity.create();
    // A poster's key, kept on its row, goes to the endpoint (_rememberLxmfKey):
    // this page has none, so it goes nowhere.
    const self = { _channelPublishes: new ChannelPublishes(), _onMsg: [], channelOnScreen: (name) => name === onScreen, _endpoint: null };
    install(self, { addressHexOf, PeerRatchets: { load: () => null }, console: quiet }, ["async _rememberLxmfKey(publicKey, endpoint = this._endpoint)"]);
    const handle = compile("async _handleChannelPacket(packetData)", {
        Buffer, DistroManager: { has: false }, Harness, console: quiet, channelLxmUnpack, ContactStore, Date,
        ChannelStore: { getByHash: () => ({ channelName: CHANNEL }), touch: (name) => touched.push(name) },
        ChannelMsgStore, ownLxmfDestinationHash: () => lxmfHash(me), sentTimeMs, OwnNames: { channel: null },
        ChannelSenderNamesStore: new ChannelSenderNames(names), ChannelPostNamesStore: new ChannelPostNames(names),
    })(self);
    return { handle, touched, ChannelMsgStore };
}

test("a post that comes in while the channel is open moves it to the top, one it loads on opening included", async () => {
    const { handle, touched, ChannelMsgStore } = await page(CHANNEL);
    // Posted an hour ago, while nobody had the channel open: a pull on opening brings it in.
    const missed = await channelLxmPack(CHANNEL, await Identity.create(), "while you were away", DN.ABSENT, Date.now() - 3_600_000);
    assert.equal(await handle(missed.wire), true);
    assert.equal(ChannelMsgStore.get(CHANNEL).length, 1);
    assert.deepEqual(touched, [CHANNEL]);
    // The same post again (a later pull): nothing new came in.
    assert.equal(await handle(missed.wire), true);
    assert.deepEqual(touched, [CHANNEL], "a post already held does not move it again");
});

test("a post that comes in while the channel is not open leaves it in its place", async () => {
    for (const onScreen of [null, "another.channel"]) {
        const { handle, touched, ChannelMsgStore } = await page(onScreen);
        const post = await channelLxmPack(CHANNEL, await Identity.create(), "nobody is looking", DN.ABSENT);
        assert.equal(await handle(post.wire), true);
        assert.equal(ChannelMsgStore.get(CHANNEL).length, 1, "stored all the same");
        assert.deepEqual(touched, []);
    }
});

test("the chat list places a channel by when it was last active, and dates it by its latest post", () => {
    const now = Date.now();
    const A = "a".repeat(32), C = "news";
    const records = {
        [A]: [{ id: "a1", dir: "in", timestamp: now - 3_600_000, content: "an hour ago" }],
        // A post came in five minutes ago, while the channel was not open.
        [C]: [{ id: "c1", dir: "in", timestamp: now - 300_000 }],
    };
    const h = (tag, attrs, ...kids) => ({ tag, attrs: attrs ?? {}, kids: kids.flat().filter((k) => k != null) });
    const frag = { kids: [], appendChild(c) { this.kids.push(c); return c; } };
    const dated = {};
    const env = {
        h, document: { createDocumentFragment: () => frag }, navigator: {}, PrivacyFilter: { on: false },
        DistroManager: {}, RnsClient: { ownHash: "e".repeat(32) }, ownLxmfDestinationHash: () => "e".repeat(32),
        ContactStore: { chats: () => [{ destHash: A, lastSeen: 1 }], name: (x) => x.slice(0, 1) },
        GroupStore: { getAll: () => [] },
        // Last active two hours ago.
        ChannelStore: { getAll: () => [{ channelName: C, lastActivity: now - 7_200_000 }] },
        MsgStore: { get: (x) => records[x], preview: (x) => records[x].at(-1).content },
        GroupMsgStore: { get: () => [], preview: () => "" }, ChannelMsgStore: { get: (x) => records[x], preview: () => "" },
        systemMessageText: () => "", lastMessageTime,
    };
    const self = {
        state: { searchQuery: "" }, _buildContactItem: (c) => c.destHash, _buildGroupItem: (g) => g.groupId,
        _buildChannelItem: (ch, preview, lastTs) => { dated[ch.channelName] = lastTs; return ch.channelName; },
    };
    const list = () => {
        frag.kids = [];
        return compile("_buildSidebarContent()", env)(self)().kids.find((k) => k.attrs.className === "contact-list").kids;
    };
    assert.deepEqual(list(), [A, C], "below the DM of an hour ago, though its latest post is newer");
    assert.equal(dated[C], now - 300_000, "its row shows its latest post's time");
    // Active a minute ago: a post sent from it, or one that came in while it was open.
    env.ChannelStore = { getAll: () => [{ channelName: C, lastActivity: now - 60_000 }] };
    assert.deepEqual(list(), [C, A]);
    // A channel stored before it had a lastActivity goes by its latest post.
    env.ChannelStore = { getAll: () => [{ channelName: C, lastActivity: 0 }] };
    assert.deepEqual(list(), [C, A]);
});

test("touch is called on a post sent from the channel and on one that came in while it was open, never on opening", () => {
    assert.equal([...app.matchAll(/ChannelStore\.touch\(/g)].length, 3,
        "two in sendChannelMessage (a post the exchange refused at once, a post sent), one in _handleChannelPacket");
    assert.equal(methodBody("async sendChannelMessage(channelName, content)").match(/ChannelStore\.touch\(channelName\);/g)?.length, 2);
    // Asked of the post's own channel: whether it is open on a screen.
    assert.match(methodBody("async _handleChannelPacket(packetData)"),
        /if \(this\.channelOnScreen\(ch\.channelName\)\) ChannelStore\.touch\(ch\.channelName\);/);
    for (const opening of ["async openChannel(channelName)", "async pullChannel(channelName)", "openChat(hash, activateChannel = true)"])
        assert.doesNotMatch(methodBody(opening), /ChannelStore\.touch|lastActivity/, opening);
});
