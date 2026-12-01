/**
 * CHANNEL PAGING BY HAND — "Load earlier messages".
 *
 * RFed.md §4.4: `/channel/pull channel` answers one page of what the node
 * queued for this device under the channel, `[true, [post, ...], more]`
 * (§3.5), oldest first. Android and iOS page channel history by hand
 * ("Load earlier messages": ConversationScreen.kt:739-760,
 * ConversationView.swift:478-507). Until 2026-09-30 the web followed more
 * on its own, one pull per completed non-empty page, and had no control.
 * Now:
 *   - a channel is pulled one page per explicit open (openChannel), and
 *     one page per click;
 *   - the control, first in the open channel's message list (at the top,
 *     where the phones have it), appears once the node has said it holds
 *     more, says "Loading…" while a pull runs, and follows the pull's start
 *     and completion in place;
 *   - what a hello lists as waiting under a channel is pulled by the run
 *     after it, page after page while the node says more, up to
 *     RFED_HELLO_PULL_PAGES (_pullListedChannel, as the phones pull it);
 *     what is left after them is the control's;
 *   - /distro/pull, which is message delivery and not history, still
 *     follows more on its own.
 *
 * The real shipped bodies from app.js (pullChannel, channelPullState,
 * _pullListedChannel, _rfedRefusalClosesLink, _buildChannelLoadMore,
 * _syncChannelLoadMore, the onMessage listener, _pullDistroMessages) run
 * over a small fake DOM and a scripted node.
 *
 * Run: node --test channel_load_more.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import * as msgpack from "./lib/reticulum/msgpack.js";
import * as Rfed from "./lib/rfed.js";
import { app as source, constValue, fn, install, until, settles, events, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

// ── a fake DOM, just enough for h(), getElementById and replaceWith ─────────

class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.parent = null;
        this.attrs = {};
        this.listeners = {};
        this.style = {};
        this.className = "";
        this.disabled = false;
    }
    appendChild(c) { if (c && typeof c === "object") c.parent = this; this.children.push(c); return c; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    get id() { return this.attrs.id ?? ""; }
    addEventListener(type, f) { (this.listeners[type] ??= []).push(f); }
    click() { if (!this.disabled) for (const f of this.listeners.click ?? []) f(); }
    replaceWith(other) {
        const list = this.parent.children;
        list[list.indexOf(this)] = other;
        other.parent = this.parent;
        this.parent = null;
    }
    get textContent() { return this.children.map((c) => c.textContent ?? "").join(""); }
    find(test) {
        for (const c of this.children) {
            if (!(c instanceof El)) continue;
            if (test(c)) return c;
            const below = c.find(test);
            if (below) return below;
        }
        return null;
    }
}
const page = new El("body");
const document = {
    createElement: (tag) => new El(tag),
    createTextNode: (text) => ({ textContent: text }),
    getElementById: (id) => page.find((e) => e.id === id),
};
const h = fn("h", "tag, a={}, ...kids", { document });

/** The body of `RnsClient.onMessage((msg, peerHash) => {…})` in App, compiled over `env`. */
function onMessageListener(env) {
    const marker = "RnsClient.onMessage((msg, peerHash) => {";
    const start = source.indexOf(marker);
    assert.notEqual(start, -1, "the UI's onMessage listener is missing from app.js");
    let depth = 0;
    const open = start + marker.length - 1;
    for (let i = open; i < source.length; i++) {
        if (source[i] === "{") depth++;
        else if (source[i] === "}" && --depth === 0) {
            const body = source.slice(open + 1, i).replaceAll("this.", "self.");
            const names = Object.keys(env);
            const f = new Function(...names, "self", "msg", "peerHash", body);
            return (self) => (msg, peerHash) => f(...names.map((n) => env[n]), self, msg, peerHash);
        }
    }
    throw new Error("could not brace-match the onMessage listener");
}

const CHANNEL = { channelName: "general", channelHash: Buffer.from("general".padEnd(16, "_")).toString("hex"), isSubscribed: true };
const ChannelStore = { get: (name) => (name === CHANNEL.channelName ? CHANNEL : null), getAll: () => [CHANNEL] };
/** A post as a page carries it: the post alone, under the channel the pull named. */
const post = (n) => Buffer.from(`post-${n}`);
/** An answer as the link hands it over: packed by the node, decoded by lib/reticulum's msgpack. */
const asSent = (value) => msgpack.decode(msgpack.encode(value));
/** A page as the link hands it over. */
const page_ = (posts, more) => asSent([true, posts, more]);
const RFED_HELLO_PULL_PAGES = constValue("RFED_HELLO_PULL_PAGES");

/**
 * The open channel "general": the real RnsClient pull bodies over a node that
 * answers each /channel/pull when the test says, and the real App control
 * and listener. `ui` records what the listener did besides the control;
 * `said` what the client logged; `closed` the links a refusal closed.
 */
function openChannel() {
    page.children = [];
    const requests = [];
    const asked = events();
    const handled = [];
    const said = [];
    const closed = [];
    const client = {
        _rfedPullState: new Map(), _rfedLinkGeneration: 1, _onMsg: [],
        _rfedRequest: (path, payload) => new Promise((resolve, reject) => { requests.push({ path, payload, answer: resolve, fail: reject }); asked.notify(); }),
        _handleChannelPacket: async (data) => {
            const bytes = Buffer.from(data);
            assert.equal(bytes.subarray(0, 16).toString("hex"), CHANNEL.channelHash, "a post is handled in the channel's wire form, channel | post");
            handled.push(bytes.subarray(16).toString());
            return true;
        },
        _closeRefusedRfedLink: (key, what) => closed.push(`${key}: ${what}`),
    };
    install(client, {
        ChannelStore, Rfed, Buffer, RFED_HELLO_PULL_PAGES,
        console: { log: (...a) => said.push(a.join(" ")), warn: (...a) => said.push(a.join(" ")) },
    }, ["async pullChannel(channelName)", "channelPullState(channelName)", "async _pullListedChannel(ch)", "_rfedRefusalClosesLink(read, what)"]);
    // Every pull, the control's clicks' among them, kept: a pull tells its
    // end (channel-pull-complete) before its promise settles, and the click
    // took its promise first, so once they have settled all of it has run.
    const pulls = [];
    const pull = client.pullChannel;
    client.pullChannel = (...args) => { const pulling = pull(...args); pulls.push(pulling); return pulling; };
    const settle = () => settles(Promise.allSettled(pulls), "the pulls started");

    const ui = [];
    const app = {
        state: { view: "main", activeHash: CHANNEL.channelName },
        _checkDayTurn() {},
        _syncOpenChatMessages: () => { ui.push("sync messages"); return true; },
        _syncOpenChatStatuses: () => ui.push("sync statuses"),
        _refreshNameLabels: () => ui.push("labels"),
        _refreshSidebar: () => ui.push("sidebar"),
        _scrollChatBottom: () => ui.push("scroll"),
    };
    const warnings = [];
    install(app, { h, document, RnsClient: client, ChannelStore, console: { warn: (...a) => warnings.push(a.join(" ")) } },
        ["_buildChannelLoadMore(channelName)", "_syncChannelLoadMore()"]);
    client._onMsg.push(onMessageListener({
        GroupStore: { isGroupChat: () => false }, ChannelStore, ChannelMsgStore: { get: () => [] }, MsgStore: { get: () => [] },
        requestAnimationFrame: (f) => f(),
    })(app));

    // The channel view: its list, the control first in it (at the top, as
    // on the phones), then the composer.
    page.appendChild(h("div", { className: "message-list", id: "msg-list" }, app._buildChannelLoadMore(CHANNEL.channelName)));
    page.appendChild(h("div", { className: "composer" }));
    const control = () => document.getElementById("channel-load-more");
    const button = () => control().find((e) => e.tagName === "BUTTON");
    /** Answer each request as it comes with the next of `pages`, until they run out. */
    const answerEach = (pages) => {
        let answered = 0;
        const step = () => {
            while (answered < requests.length && answered < pages.length) requests[answered].answer(pages[answered++]);
            if (answered < pages.length) setImmediate(step);
        };
        step();
    };
    return { client, app, requests, asked, handled, ui, warnings, said, closed, control, button, answerEach, settle };
}

test("the control appears once the node says it holds more, pulls one page per click, and says Loading… meanwhile", async () => {
    const v = openChannel();
    assert.ok(v.control(), "the slot is in the channel view");
    assert.match(v.control().className, /\bhidden\b/, "nothing is known yet: no control");
    assert.equal(v.button(), null);

    // The open's pull (openChannel): one page, and the node holds more.
    const opening = v.client.pullChannel(CHANNEL.channelName);
    assert.equal(v.requests.length, 1);
    assert.equal(v.requests[0].path, "/channel/pull");
    assert.match(v.control().className, /\bhidden\b/, "still nothing known while the first page comes");
    v.requests[0].answer(page_([post(1)], true));
    assert.equal(await opening, true); // the end of its work
    assert.deepEqual(v.handled, ["post-1"]);
    assert.equal(v.requests.length, 1, "nothing pulls the next page on its own");
    assert.doesNotMatch(v.control().className, /\bhidden\b/);
    assert.equal(v.button().textContent, "Load earlier messages");
    assert.equal(v.button().disabled, false);

    // A click: the next page, and the control says so until it is answered.
    v.button().click();
    assert.equal(v.requests.length, 2, "one /channel/pull per click");
    assert.equal(v.requests[1].path, "/channel/pull");
    assert.deepEqual(Rfed.decode(v.requests[1].payload), Buffer.from(CHANNEL.channelHash, "hex"), "`/channel/pull channel`: for this channel, as a bin");
    assert.equal(v.button().textContent, "Loading…");
    assert.equal(v.button().disabled, true, "no second click while it runs");
    v.button().click();
    v.client.pullChannel(CHANNEL.channelName);
    assert.equal(v.requests.length, 2, "nor a second pull");

    // The last page.
    v.requests[1].answer(page_([post(2), post(3)], false));
    await v.settle();
    assert.deepEqual(v.handled, ["post-1", "post-2", "post-3"], "each post of the page, in order");
    assert.match(v.control().className, /\bhidden\b/, "the node holds no more: the control goes");
    assert.equal(v.requests.length, 2);
    assert.deepEqual(v.warnings, []);
});

test("a pull that fails leaves the control as the last answer left it, ready for another click", async () => {
    const v = openChannel();
    const first = v.client.pullChannel(CHANNEL.channelName);
    v.requests[0].answer(page_([post(1)], true));
    await first; // the end of its work

    // No answer: the request failed by its own events.
    v.button().click();
    v.requests[1].fail(new Error("/channel/pull: the link closed before a response"));
    await v.settle();
    assert.equal(v.button().textContent, "Load earlier messages");
    assert.equal(v.button().disabled, false);
    assert.equal(v.warnings.length, 1, "the failure is logged");

    // A refusal: said, and the control is as the last page left it.
    v.button().click();
    v.requests[2].answer(asSent([false, "invalid"]));
    await v.settle();
    assert.equal(v.button().textContent, "Load earlier messages");
    assert.equal(v.warnings.length, 2);
    assert.match(v.warnings[1], /Load earlier for #general failed: channel pull: refused: invalid$/);
    assert.deepEqual(v.closed, [], "a refusal other than no_identity or no_hello closes nothing");

    // no_hello: the link is closed, so the next one says hello afresh (RFed.md §3.1).
    v.button().click();
    v.requests[3].answer(asSent([false, "no_hello"]));
    await v.settle();
    assert.deepEqual(v.closed, ["link: 📡 channel /channel/pull refused no_hello"]);
    assert.equal(v.button().textContent, "Load earlier messages", "ready for the click on the next link");
    assert.equal(v.requests.length, 4);
});

test("a pull's start and completion repaint only the open channel's control: not the list, the sidebar or the scroll", async () => {
    const v = openChannel();
    const pull = v.client.pullChannel(CHANNEL.channelName);
    v.requests[0].answer(page_([], true));
    await pull; // the end of its work
    assert.deepEqual(v.ui, [], "the posts a pull brings repaint the list with their own event (channel-receive)");
    assert.equal(v.button().textContent, "Load earlier messages");

    // Another chat is open: its view is left alone.
    v.app.state.activeHash = "someone else";
    const before = v.control();
    v.client._rfedPullState.clear();
    v.client._onMsg[0]({ kind: "channel-pull-complete" }, CHANNEL.channelName);
    assert.equal(v.control(), before);

    // A post still goes through the message path.
    v.app.state.activeHash = CHANNEL.channelName;
    v.client._onMsg[0]({ kind: "channel-receive" }, CHANNEL.channelName);
    assert.deepEqual(v.ui, ["sync messages", "sync statuses", "labels", "sidebar", "scroll"]);
});

test("the hello's run follows more, page after page, and stops when the node holds no more", async () => {
    const v = openChannel();
    const listed = v.client._pullListedChannel(CHANNEL);
    v.answerEach([page_([post(1)], true), page_([post(2)], true), page_([post(3)], false)]);
    await listed; // the end of its work
    assert.equal(v.requests.length, 3, "each page that said more followed, and the last one not");
    assert.ok(v.requests.every((r) => r.path === "/channel/pull"));
    assert.deepEqual(v.handled, ["post-1", "post-2", "post-3"]);
    assert.match(v.control().className, /\bhidden\b/, "nothing left for the control");
    assert.deepEqual(v.warnings, []);
});

test("the hello's run pulls at most RFED_HELLO_PULL_PAGES pages; what is left after them is the control's, one page per click", async () => {
    assert.equal(RFED_HELLO_PULL_PAGES, 8, "as the phones pull (iOS pushPullPages, Android ACTIVE_EDGE_PULL_PAGES)");
    const v = openChannel();
    const listed = v.client._pullListedChannel(CHANNEL);
    v.answerEach(Array.from({ length: RFED_HELLO_PULL_PAGES + 2 }, (_, i) => page_([post(i + 1)], true)));
    await listed; // the end of its work
    assert.equal(v.requests.length, RFED_HELLO_PULL_PAGES, "the bound, though the node still says more");
    assert.equal(v.handled.length, RFED_HELLO_PULL_PAGES);
    assert.ok(v.said.includes(`[retichat] 📡 RFed hello: #general pulled ${RFED_HELLO_PULL_PAGES} pages, more is queued: "Load earlier messages" pulls it`));
    assert.equal(v.button().textContent, "Load earlier messages", "the rest is the user's");
    v.button().click();
    assert.equal(v.requests.length, RFED_HELLO_PULL_PAGES + 1, "one page per click");
});

test("a pull the hello's run asks that fails is said, and the run is not stopped by it", async () => {
    const v = openChannel();
    const listed = v.client._pullListedChannel(CHANNEL);
    v.requests[0].answer(page_([post(1)], true));
    await until(v.asked.watch, () => v.requests.length === 2, "the run's next page asked");
    v.requests[1].fail(new Error("/channel/pull: no response within 14000 ms"));
    await listed;
    assert.equal(v.requests.length, 2, "not asked again: the next hello, or a click, is the next event");
    assert.ok(v.said.includes("[retichat] 📡 RFed hello: #general not pulled: /channel/pull: no response within 14000 ms"));
    assert.equal(v.button().textContent, "Load earlier messages", "as the last page left it");
});

test("/distro/pull still drains on its own, one pull per non-empty page; /channel/pull takes one page", async () => {
    // The distro pull is message delivery, not history: the device must get
    // every message the node deferred for it without a click.
    const requests = [];
    const message = () => Buffer.concat([Buffer.alloc(16, 0xd0), Buffer.alloc(64)]);
    const answers = [page_([message()], true), page_([message()], true), page_([], true)];
    const self = {
        _distroPullInFlight: null, _rfedLinkState: new Map(),
        _rfedRequest: async (path, packed) => { requests.push(`${path} ${Buffer.from(packed).toString("hex")}`); return answers.shift(); },
        _handleDistroBlob: async () => true,
        _rfedRefusalClosesLink: () => false, _rfedDeferUntilAnnounce() {}, _redriveRfedLink() {},
    };
    install(self, {
        DistroManager: { has: true }, Rfed, console: { log() {}, warn() {}, error() {} },
        RFED_LINK_FAILED: constValue("RFED_LINK_FAILED"),
    }, ["async _pullDistroMessages()"]);
    await self._pullDistroMessages(); // the end of its work
    assert.deepEqual(requests, ["/distro/pull c0", "/distro/pull c0", "/distro/pull c0"],
        "two pages that said more, each followed; the empty one that also said more is not");

    const v = openChannel();
    const pull = v.client.pullChannel(CHANNEL.channelName);
    v.requests[0].answer(page_([post(1)], true));
    await pull; // the end of its work
    assert.equal(v.requests.length, 1, "the same answer for a channel waits for the user");
});
