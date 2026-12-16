/**
 * The status dot's pulse for work in the background: a green dot pulses
 * slowly while the session syncs with its RFed node, pulls, or makes its
 * network stamp (App._applyBusy). The session counts its work by kind
 * (RnsClient.busy, busyWith) and tells its listeners when a kind starts or
 * stops; a tab that is a window onto the session's shared worker hears that
 * as the session's "busy" event, with the kinds in its state.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { constValue, install, methodBody, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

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
    const self = { _lxmf: lxmf, _cfg: { propagationNodeHash: "aa", propagationNodePubKey: "bb" }, _exchangeIsDown: () => false };
    install(self, { Harness: { event() {} }, console: { log() {}, warn() {} } }, ["async _fetchPropagatedMessages()", "_needPropagationNode()"]);
    const fetching = self._fetchPropagatedMessages();
    assert.deepEqual([...self._busy.keys()], ["pull"]);
    finish({ listed: 0, downloaded: 0, purged: 0 });
    await fetching;
    assert.equal(self._busy.size, 0);
});

test("the RFed link until the node takes its hello, the run after the hello, and the Distro and channel pulls count too", () => {
    assert.match(methodBody("_ensureRfedLink()"), /this\._rfedLinkPromises\.set\(key, promise\);\n(.*\n)*?\s*this\.busyWith\("sync", \(\) => promise\)\.catch\(\(\) => \{\}\);/);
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
    assert.match(methodBody("_wire()"), /RnsClient\.onBusy\(\(\) => this\._applyBusy\(\)\);/);
    // A tab that opens while the work runs, which hears no busy event for
    // it, pulses from its first render.
    assert.match(methodBody("render()"), /this\._applyStatusDot\(\);\n\s*this\._applyBusy\(\);/);
});

/** A page with the status dot, as _applyStatusDot and _applyBusy see it. */
function page() {
    class El {
        constructor() { this.title = ""; this._classes = new Set(); }
        set className(v) { this._classes = new Set(String(v).split(/\s+/).filter(Boolean)); }
        get className() { return [...this._classes].join(" "); }
        get classList() {
            return {
                toggle: (c, on) => { if (on) this._classes.add(c); else this._classes.delete(c); },
                contains: (c) => this._classes.has(c),
            };
        }
    }
    const dot = new El();
    return { dot, document: { getElementById: (id) => (id === "status-dot" ? dot : null) } };
}

test("the dot pulses while the session works, keeps the pulse when it is drawn again, and stops a moment after the last work", async () => {
    const p = page();
    const RnsClient = { _status: "online", _busy: new Map() };
    const self = {};
    install(self, { document: p.document, RnsClient, EXCHANGE_BLOCKED_NOTICE: constValue("EXCHANGE_BLOCKED_NOTICE"), BUSY_LINGER_MS: 20 },
        ["_applyStatusDot()", "_applyBusy()"]);

    self._applyStatusDot();
    self._applyBusy();
    assert.equal(p.dot.className, "status-dot online", "no pulse while nothing runs");

    RnsClient._busy = new Map([["stamp", 1]]);
    self._applyBusy();
    assert.equal(p.dot.className, "status-dot online busy");
    self._applyStatusDot();
    assert.equal(p.dot.className, "status-dot online busy", "drawn again (a status change, a render): still pulsing");

    RnsClient._busy = new Map();
    self._applyBusy();
    assert.ok(p.dot.classList.contains("busy"), "still pulsing for a moment after the last work");
    RnsClient._busy = new Map([["pull", 1]]);
    self._applyBusy();
    await sleep(40);
    assert.ok(p.dot.classList.contains("busy"), "work that started within the moment kept it pulsing");

    RnsClient._busy = new Map();
    self._applyBusy();
    await sleep(40);
    assert.equal(p.dot.className, "status-dot online");
    self._applyStatusDot();
    assert.equal(p.dot.className, "status-dot online", "drawn again, it stays still");
});

test("only a green dot pulses for the work, slower and shallower than a dot that is connecting", () => {
    const css = readFileSync(new URL("./style.css", import.meta.url), "utf8");
    assert.match(css, /\.status-dot\.online\.busy \{ animation: pulse-dot-soft 2\.4s ease-in-out infinite; \}/);
    assert.match(css, /@keyframes pulse-dot-soft \{\n\s*0%, 100% \{ opacity: 1; \}\n\s*50% \{ opacity: 0\.45; \}\n\}/);
    assert.match(css, /\.status-dot\.connecting \{ background: var\(--warning\); animation: pulse-dot 1\.2s ease-in-out infinite; \}/);
    assert.match(css, /@keyframes pulse-dot \{\n\s*0%, 100% \{ opacity: 1; \}\n\s*50% \{ opacity: 0\.35; \}\n\}/);
});
