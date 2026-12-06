/**
 * The loading indicator: one bar along the top of the page while the app
 * starts or connects, and while the session syncs with its RFed node, pulls,
 * or makes its network stamp (App._applyBusy). The session counts its work
 * by kind (RnsClient.busy, busyWith) and tells its listeners when a kind
 * starts or stops; a tab that is a window onto the session's shared worker
 * hears that as the session's "busy" event, with the kinds in its state.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { constValue, fn, install, methodBody, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const BUSY_SAYS = constValue("BUSY_SAYS");

function counter() {
    const self = { _busy: new Map(), _onBusy: [] };
    install(self, {}, ["busy(reason, on)", "async busyWith(reason, work)"]);
    const heard = [];
    self._onBusy.push(() => heard.push([...self._busy.keys()].join(",")));
    return { self, heard };
}

test("the session counts its work by kind; its listeners hear a kind start and stop, not each piece of it", () => {
    const { self, heard } = counter();
    self.busy("pull", true);
    self.busy("pull", true);
    self.busy("sync", true);
    assert.deepEqual(heard, ["pull", "pull,sync"]);
    self.busy("pull", false);
    assert.deepEqual([...self._busy.keys()], ["pull", "sync"], "one pull still runs");
    self.busy("pull", false);
    self.busy("sync", false);
    assert.deepEqual(heard, ["pull", "pull,sync", "sync", ""]);
    assert.equal(self._busy.size, 0);
});

test("work that fails still ends its count, and work that succeeds gives its result", async () => {
    const { self } = counter();
    await assert.rejects(self.busyWith("pull", async () => { throw new Error("no answer"); }), /no answer/);
    assert.equal(self._busy.size, 0);
    assert.equal(await self.busyWith("sync", async () => 7), 7);
    assert.equal(self._busy.size, 0);
});

test("a fetch from the propagation node counts as a pull while it runs", async () => {
    let finish;
    const lxmf = { fetch: () => new Promise((resolve) => { finish = resolve; }) };
    const self = { _lxmf: lxmf, _cfg: { propagationNodeHash: "aa" }, _exchangeIsDown: () => false };
    install(self, { Harness: { event() {} }, console: { log() {}, warn() {} } }, ["async _fetchPropagatedMessages()"]);
    const fetching = self._fetchPropagatedMessages();
    assert.deepEqual([...self._busy.keys()], ["pull"]);
    finish({ listed: 0, downloaded: 0, purged: 0 });
    await fetching;
    assert.equal(self._busy.size, 0);
});

test("the RFed link until the node takes its hello, the run after the hello, and the Distro and channel pulls count too", () => {
    assert.match(methodBody("_ensureRfedLink()"), /this\._rfedLinkPromises\.set\(key, promise\);\n.*\n\s*this\.busyWith\("sync", \(\) => promise\)\.catch\(\(\) => \{\}\);/);
    assert.match(methodBody("_takeHello(link, hello, comingUp)"), /this\._rfedHelloRun = run;\n.*\n\s*this\.busyWith\("sync", \(\) => run\)\.catch\(\(\) => \{\}\);/);
    assert.match(methodBody("async _pullDistroMessages()"), /return await this\.busyWith\("pull", \(\) => pull\);/);
    const pullChannel = methodBody("async pullChannel(channelName)");
    assert.match(pullChannel, /this\.busy\("pull", true\);\n\s*try \{/);
    assert.match(pullChannel, /\} finally \{\n\s*this\.busy\("pull", false\);/);
});

test("a tab onto the shared worker hears the session's work: its kinds in the state, and a busy event", () => {
    assert.equal(constValue("SESSION_EVENTS").busy, "_onBusy");
    assert.match(methodBody("state()"), /busy: \[\.\.\.RnsClient\._busy\.keys\(\)\],/);
    assert.match(methodBody("apply(state)"), /RnsClient\._busy = new Map\(\(state\.busy \?\? \[\]\)\.map\(\(reason\) => \[reason, 1\]\)\);/);
    const wire = methodBody("_wire()");
    assert.match(wire, /RnsClient\.onStatus\(\(\) => this\._applyBusy\(\)\);/);
    assert.match(wire, /RnsClient\.onBusy\(\(\) => this\._applyBusy\(\)\);/);
    assert.match(methodBody("render()"), /this\._applyStatusDot\(\);\n\s*this\._applyBusy\(\);/);
});

test("start-up keeps the bar on until it reaches the connection, by either way in", () => {
    for (const signature of ["async start()", "async _enterApp()"]) {
        const body = methodBody(signature);
        assert.match(body, /this\._starting = true;\n\s*this\.render\(\);/, signature);
        assert.match(body, /\} finally \{\n\s*this\._started\(\);\n\s*\}/, signature);
    }
});

/** A page with what _applyBusy touches: elements by id, classes, attributes, the body. */
function page() {
    const byId = new Map();
    const prepended = [];
    class El {
        constructor(tag) { this.tagName = tag.toUpperCase(); this.attrs = {}; this.title = ""; this._classes = new Set(); }
        set className(v) { this._classes = new Set(String(v).split(/\s+/).filter(Boolean)); }
        get className() { return [...this._classes].join(" "); }
        get classList() {
            return { add: (c) => this._classes.add(c), remove: (c) => this._classes.delete(c), contains: (c) => this._classes.has(c) };
        }
        setAttribute(k, v) { this.attrs[k] = String(v); if (k === "id") byId.set(String(v), this); }
        removeAttribute(k) { delete this.attrs[k]; }
        appendChild(c) { return c; }
    }
    const document = {
        createElement: (tag) => new El(tag),
        createTextNode: (text) => ({ textContent: text }),
        getElementById: (id) => byId.get(id) ?? null,
        body: { prepend: (el) => prepended.push(el) },
    };
    return { document, prepended, h: fn("h", "tag, a={}, ...kids", { document }) };
}

test("the bar is on while the app starts or connects or the session works, says which, and goes a moment after the last", async () => {
    const p = page();
    const RnsClient = { _status: "offline", _busy: new Map() };
    const self = {};
    install(self, { document: p.document, h: p.h, RnsClient, BUSY_SAYS, BUSY_LINGER_MS: 20 }, ["_applyBusy()"]);

    self._starting = true;
    self._applyBusy();
    const bar = p.document.getElementById("busy");
    assert.ok(bar, "made on first use");
    assert.equal(bar.attrs.role, "progressbar");
    assert.ok(bar.classList.contains("on"));
    assert.equal(bar.attrs["aria-label"], "Connecting");

    self._starting = false;
    RnsClient._status = "connecting";
    self._applyBusy();
    assert.ok(bar.classList.contains("on"), "connecting keeps it on");

    RnsClient._status = "online";
    RnsClient._busy = new Map([["sync", 1], ["pull", 1]]);
    self._applyBusy();
    assert.equal(bar.attrs["aria-label"], "Syncing with the RFed node, Fetching messages");
    assert.equal(bar.title, bar.attrs["aria-label"]);

    RnsClient._busy = new Map();
    self._applyBusy();
    assert.ok(bar.classList.contains("on"), "still on for a moment after the last work");
    RnsClient._busy = new Map([["stamp", 1]]);
    self._applyBusy();
    await sleep(40);
    assert.ok(bar.classList.contains("on"), "work that started within the moment kept it on");
    assert.equal(bar.attrs["aria-label"], BUSY_SAYS.stamp);

    RnsClient._busy = new Map();
    self._applyBusy();
    await sleep(40);
    assert.ok(!bar.classList.contains("on"));
    assert.equal(bar.attrs["aria-hidden"], "true");
    assert.equal(p.prepended.length, 1, "one bar, made once, on the page outside #app");
});
