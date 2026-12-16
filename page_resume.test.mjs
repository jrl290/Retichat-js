/**
 * REGRESSION GUARD — the page coming back re-drives the persistent links.
 *
 * Android pulls an open channel on every ON_RESUME (ConversationScreen.kt
 * 618-635) and re-opens its links on a network change
 * (ConnectionStateManager.kt onNetworkReconnect); iOS re-opens the rfed link,
 * syncs the propagation node and pulls the distro on scenePhase .active
 * (RetichatApp.swift 281-310). Until 2026-09-30 the web client did none of
 * it: a tab that came back online or visible after its links died (hidden
 * tabs' timers are throttled) got nothing until the next reload.
 *
 * RnsClient hooks window "online", document "visibilitychange" to visible
 * and "pageshow" from the back/forward cache once per connection, and
 * disconnect() unhooks them. Each is an explicit event (_onPageResume): it
 * arms every persistent link's one-shot re-open, re-drives rfed.link when it
 * is down, and collects what the nodes hold meanwhile: at the RFed node by
 * saying the hello again on the link that is up, whose answer lists what
 * waits there and which the run after it pulls (RFed.md §3.2,
 * _rfedHelloAgain; iOS RfedHello.collect says it again on a held link), at
 * the propagation node by sending what was parked for it and LXMF's /get
 * (_initPropagation; lib/lxmf opens its link to the node when it needs one).
 * Until RFed version 3 it pulled the channel on screen and the distro
 * itself. Only the tab holding the identity does anything. Where the
 * session runs in the site's shared worker (LXMF_BEHAVIOUR.md §11.1), a tab
 * sends these events to it (SessionViewBridge), and SessionWorker.page
 * resumes as above.
 *
 * The exchange coming back after it went down is the same event
 * (_followExchange), the web's interface up-edge (app-links
 * interface_online): without it an outage long enough to time the links out
 * left a visible, idle tab without them, since rfed announces every 6 h.
 * While the exchange is down nothing is re-driven (_exchangeIsDown).
 *
 * These run the real shipped method bodies from app.js against stubs.
 * Run: node --test page_resume.test.mjs
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { LinkState } from "./lib/reticulum/index.js";
import { install, until, events, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const app = await readFile(new URL("./app.js", import.meta.url), "utf8");

function extractMethod(signature) {
    const start = app.indexOf(`\n    ${signature} {`);
    assert.notEqual(start, -1, `${signature} is missing from app.js`);
    const open = app.indexOf("{", start + signature.length);
    let depth = 0;
    for (let i = open; i < app.length; i++) {
        if (app[i] === "{") depth++;
        else if (app[i] === "}" && --depth === 0) return app.slice(open + 1, i);
    }
    throw new Error(`could not brace-match ${signature}`);
}

function compile(signature, env) {
    const body = extractMethod(signature).replaceAll("this.", "self.");
    const params = signature.slice(signature.indexOf("(") + 1, signature.lastIndexOf(")"))
        .split(",").map((p) => p.trim()).filter(Boolean);
    const names = Object.keys(env);
    const fn = new Function(...names, "self", ...params, body);
    return (self) => (...args) => fn(...names.map((n) => env[n]), self, ...args);
}

const RFED_PERSISTENT_KEYS = new Function(`return ${/\nconst RFED_PERSISTENT_KEYS = (\[[^\]]*\]);/.exec(app)[1]};`)();
const quiet = { log() {}, warn() {}, error() {} };

/** A page: window and document as event targets, the document's visibility settable. */
function makePage() {
    const window = new EventTarget();
    const document = new EventTarget();
    document.visibilityState = "hidden";
    const pageshow = (persisted) => Object.assign(new Event("pageshow"), { persisted });
    return { window, document, pageshow };
}

function makeHooks(page) {
    const resumes = [];
    const self = { _pageHooks: null, _onPageResume: (trigger) => resumes.push(trigger) };
    const env = { window: page.window, document: page.document };
    self._hookPageLifecycle = compile("_hookPageLifecycle()", env)(self);
    self._unhookPageLifecycle = compile("_unhookPageLifecycle()", env)(self);
    return { self, resumes };
}

test("online, visible and a return from the back/forward cache each resume the page, once per event", () => {
    const page = makePage();
    const { self, resumes } = makeHooks(page);
    self._hookPageLifecycle();
    self._hookPageLifecycle(); // a second connect() must not hook twice

    page.window.dispatchEvent(new Event("online"));
    assert.deepEqual(resumes, ["online"]);

    page.document.visibilityState = "hidden";
    page.document.dispatchEvent(new Event("visibilitychange"));
    assert.deepEqual(resumes, ["online"], "going hidden is not a resume");
    page.document.visibilityState = "visible";
    page.document.dispatchEvent(new Event("visibilitychange"));
    assert.deepEqual(resumes, ["online", "visible"]);

    page.window.dispatchEvent(page.pageshow(false));
    assert.deepEqual(resumes, ["online", "visible"], "a fresh load is not a resume: connect() is running");
    page.window.dispatchEvent(page.pageshow(true));
    assert.deepEqual(resumes, ["online", "visible", "pageshow"]);

    self._unhookPageLifecycle();
    page.window.dispatchEvent(new Event("online"));
    page.document.dispatchEvent(new Event("visibilitychange"));
    page.window.dispatchEvent(page.pageshow(true));
    assert.equal(resumes.length, 3, "a stopped connection hears nothing");
    assert.equal(self._pageHooks, null);
});

test("without a window (Node, a worker) nothing is hooked", () => {
    const self = { _pageHooks: null };
    compile("_hookPageLifecycle()", { window: undefined, document: undefined })(self)();
    assert.equal(self._pageHooks, null);
});

test("connect() hooks the page events and disconnect() unhooks them", () => {
    assert.match(extractMethod("async connect()"), /this\._hookPageLifecycle\(\);/);
    assert.match(extractMethod("disconnect()"), /this\._unhookPageLifecycle\(\);/);
});

/** _onPageResume over recorded stubs. `helloAgain` answers the hello said
 *  again (a promise, as _rfedHelloAgain's). */
function makeResume({ rfedLink = null, distro = true, held = true, connected = true, exchangeDown = false,
    helloAgain = () => Promise.resolve({ ok: true }) } = {}) {
    const calls = [];
    const helloOn = [];
    const warnings = [];
    const said = events(); // each warning, as it is said
    const self = {
        _endpoint: connected ? {} : null,
        _exchangeIsDown: () => exchangeDown,
        _rfedLinks: new Map(rfedLink ? [["link", rfedLink]] : []),
        _rfedReopenArmed: new Set(),
        _rfedUsing: null,
        _rfedHelloAgain: (link, trigger) => { calls.push(`hello again (${trigger})`); helloOn.push(link); return helloAgain(); },
        // What a resume no longer does itself (RFed version 3): the hello's answer lists what waits.
        pullChannel: (name) => calls.push(`pull #${name}`),
        _pullDistroMessages: () => calls.push("pull distro"),
        _redriveRfedLink: (key, trigger) => calls.push(`redrive ${key} (${trigger})`),
        _probeHome: (trigger) => calls.push(`probe home (${trigger})`),
        _initPropagation: (trigger) => calls.push(`propagation (${trigger})`),
    };
    const env = { ActiveTab: { held }, DistroManager: { has: distro }, LinkState, RFED_PERSISTENT_KEYS,
        console: { ...quiet, warn: (...a) => { warnings.push(a.join(" ")); said.notify(); } } };
    self._onPageResume = compile("_onPageResume(trigger)", env)(self);
    return { self, calls, helloOn, warnings, said };
}

test("a resume with rfed.link up says the hello again on it, whose answer lists what waits at the node, and turns to the propagation node", async () => {
    const rfedLink = { state: LinkState.ACTIVE };
    const { self, calls, helloOn } = makeResume({ rfedLink });
    self._onPageResume("visible");
    assert.deepEqual(calls, ["hello again (visible)", "propagation (visible)"]);
    assert.deepEqual(helloOn, [rfedLink], "on the link that is up");
    assert.deepEqual([...self._rfedReopenArmed].sort(), [...RFED_PERSISTENT_KEYS].sort(), "every persistent link's re-open is armed");

    // A hello again that fails is said, never thrown out of the page's event.
    const failing = makeResume({ rfedLink, helloAgain: () => Promise.reject(new Error("the link closed")) });
    failing.self._onPageResume("online");
    await until(failing.said.watch, () => failing.warnings.some((w) => /hello again \(online\) failed: the link closed/.test(w)),
        "the failed hello again said");

    // While the backup node is in use, home is linked again at each resume (the plan's §7).
    const onBackup = makeResume({ rfedLink });
    onBackup.self._rfedUsing = "cd".repeat(16);
    onBackup.self._onPageResume("visible");
    assert.deepEqual(onBackup.calls, ["hello again (visible)", "probe home (visible)", "propagation (visible)"]);
});

test("the propagation node at a resume: what was parked for it is sent and what it holds fetched; nothing while the exchange is down, nor without the node's key", () => {
    const run = ({ exchangeDown = false, pubKey = "ab".repeat(64), held = true } = {}) => {
        const calls = [];
        const self = {
            _endpoint: {}, _lxmf: {}, _cfg: { propagationNodePubKey: pubKey, propagationNodeHash: "cd".repeat(16) },
            _exchangeIsDown: () => exchangeDown,
            _flushPropagation: async () => { calls.push("send what was parked"); },
            _fetchPropagatedMessages: () => calls.push("fetch"),
            _requestPathAgain: (hex, what) => calls.push(`ask for ${what}`),
        };
        install(self, { ActiveTab: { held }, console: quiet }, ['_initPropagation(trigger = "announce")', "_needPropagationNode()"]);
        self._initPropagation("visible");
        return calls;
    };
    assert.deepEqual(run(), ["send what was parked", "fetch"]);
    assert.deepEqual(run({ exchangeDown: true }), [], "the exchange's return does it");
    assert.deepEqual(run({ pubKey: "" }), ["ask for the propagation node"], "the announce that answers brings its key, and does it then");
    assert.deepEqual(run({ held: false }), [], "only the tab holding the identity");
});

test("a resume with rfed.link down re-drives it; its own hello lists what waits", () => {
    const { self, calls } = makeResume({ rfedLink: null });
    self._onPageResume("online");
    assert.deepEqual(calls, ["redrive link (online)", "propagation (online)"]);

    // A STALE rfed.link is not up: the re-drive decides (it leaves a STALE
    // or establishing link to its own watchdog).
    const stale = makeResume({ rfedLink: { state: LinkState.STALE } });
    stale.self._onPageResume("pageshow");
    assert.deepEqual(stale.calls, ["redrive link (pageshow)", "propagation (pageshow)"]);
});

test("with or without a distro, a resume pulls nothing at the RFed node itself: the hello's answer says what waits under the distro", () => {
    // Until RFed version 3 a resume pulled the distro when the device held
    // one; now what waits under it is listed in the hello's answer (RFed.md
    // §3.2, list 4), and the run after it pulls only that (_runAfterHello).
    for (const distro of [true, false]) {
        const { self, calls } = makeResume({ rfedLink: { state: LinkState.ACTIVE }, distro });
        self._onPageResume("visible");
        assert.deepEqual(calls, ["hello again (visible)", "propagation (visible)"], `distro ${distro}: no pull of its own`);
    }
});

test("a resume while the exchange is still down arms the links and does nothing else; the exchange's return does the rest", () => {
    // A pull sent now would lose its request (PostInterface.sendData) and,
    // in flight until its timeout, take the place of the pull the return
    // makes (the in-flight guards).
    const up = makeResume({ rfedLink: { state: LinkState.ACTIVE }, exchangeDown: true });
    up.self._onPageResume("online");
    assert.deepEqual(up.calls, [], "no pull on the link that is still up, nor at the propagation node");
    assert.deepEqual([...up.self._rfedReopenArmed].sort(), [...RFED_PERSISTENT_KEYS].sort(), "but the event arms their re-open");

    const down = makeResume({ exchangeDown: true });
    down.self._onPageResume("visible");
    assert.deepEqual(down.calls, [], "and no re-drive of the ones that are down");
});

test("a tab without the lock, or a stopped connection, does nothing on resume", () => {
    const blocked = makeResume({ held: false });
    blocked.self._onPageResume("visible");
    assert.deepEqual(blocked.calls, [], "another tab owns the identity");
    assert.equal(blocked.self._rfedReopenArmed.size, 0, "and nothing is armed");

    const stopped = makeResume({ connected: false });
    stopped.self._onPageResume("online");
    assert.deepEqual(stopped.calls, []);
});

test("no page event pulls a channel itself, not even the one on screen: each says the hello again once, whose run pulls what its answer lists (Android ON_RESUME, iOS .active)", () => {
    // Android pulled on ON_RESUME from the channel's own screen
    // (ConversationScreen.kt:618-635), iOS from its channel view; until
    // 2026-10-01 each event pulled every channel opened this session, and
    // until RFed version 3 the channel on screen. Now the hello said again
    // on the link that is up lists what waits under every channel this
    // device has at the node (RFed.md §3.2, list 4), and the run after it
    // pulls that (_runAfterHello, _pullListedChannel).
    const rows = ["alpha", "beta", "gamma", "left"].map((name) => ({
        channelName: name, channelHash: Buffer.from(name.padEnd(16, "_")).toString("hex"), isSubscribed: name !== "left" }));
    const ChannelStore = { get: (name) => rows.find((r) => r.channelName === name) ?? null, getAll: () => rows };
    const pulls = [];
    const hellos = [];
    const screen = { name: "beta", read: 0 };
    const rfedLink = { state: LinkState.ACTIVE };
    const self = {
        _endpoint: {},
        _exchangeIsDown: () => false,
        _rfedLinks: new Map([["link", rfedLink]]),
        _rfedReopenArmed: new Set(),
        _rfedUsing: null,
        _rfedOpenedChannelHashes: new Set(rows.filter((r) => r.channelName !== "gamma").map((r) => r.channelHash)),
        _rfedPullState: new Map(),
        channelOnScreen: (name) => { screen.read++; return name === screen.name; },
        pullChannel: async (name) => { pulls.push(name); },
        _rfedHelloAgain: async (link, trigger) => { hellos.push([link, trigger]); return { ok: true }; },
        _pullDistroMessages: () => {},
        _initPropagation: () => {},
    };
    const env = { ActiveTab: { held: true }, DistroManager: { has: false }, LinkState, RFED_PERSISTENT_KEYS, ChannelStore, console: quiet };
    self._onPageResume = compile("_onPageResume(trigger)", env)(self);

    const triggers = ["visible", "online", "pageshow", "exchange back"];
    for (const trigger of triggers) self._onPageResume(trigger);
    assert.deepEqual(pulls, [], "beta on screen is not pulled by the event, nor alpha, opened earlier");
    assert.deepEqual(hellos, triggers.map((trigger) => [rfedLink, trigger]), "one hello again per event, on the link that is up");
    for (const [name, why] of [[null, "no channel on screen (a DM or the chat list)"], ["gamma", "a channel never opened"],
        ["left", "a channel left (not subscribed)"], ["nosuch", "a name that is no channel"]]) {
        screen.name = name;
        self._onPageResume("visible");
        assert.deepEqual(pulls, [], why);
    }
    assert.equal(screen.read, 0, "the resume does not ask which channel is on screen");

    // The UI still says whether a channel is on screen (a post that comes in
    // while it is open moves it to the top of the chat list): the page that
    // runs the session, of its own screen; the session's shared worker, of
    // every tab's, which each tab reports (LXMF_BEHAVIOUR.md §11.1).
    assert.match(extractMethod("_wire()"),
        /RnsClient\.channelOnScreen = \(name\) => this\.state\.activeHash === name && Boolean\(ChannelStore\.get\(name\)\);/);
    assert.match(extractMethod("start()"),
        /RnsClient\.channelOnScreen = \(name\) => \[\.\.\.this\._onScreen\.values\(\)\]\.includes\(name\);/);

    // In a tab that is a window onto the session in the shared worker, the
    // page's events go to the worker (SessionViewBridge), whose
    // SessionWorker.page hears them as a page that runs the session does:
    // each is the same one resume, and none pulls a channel itself; a tab's
    // report of its screen is only kept.
    const resumes = [];
    const worker = { started: true, _onScreen: new Map() };
    const RnsClient = { _onPageResume: (trigger) => resumes.push(trigger), pullChannel: (name) => pulls.push(name),
        _pullDistroMessages: () => pulls.push("distro") };
    const page = compile("page(event, tab)", { RnsClient })(worker);
    page({ channelOnScreen: "beta" }, "tab 1");
    assert.deepEqual([resumes, pulls, [...worker._onScreen]], [[], [], [["tab 1", "beta"]]], "the channel on a tab's screen is kept, and nothing runs");
    for (const trigger of ["visible", "online", "pageshow"]) page(trigger, "tab 1");
    assert.deepEqual(resumes, ["visible", "online", "pageshow"], "one resume per event");
    assert.deepEqual(pulls, [], "and no pull of the channel on screen");
    page("visible", "tab 2");
    worker.started = false;
    page("online", "tab 1");
    assert.deepEqual(resumes, ["visible", "online", "pageshow", "visible"], "nothing before the session has started");
    assert.doesNotMatch(extractMethod("install()"), /pullChannel\(|_pullDistroMessages\(/, "the tab's page events go to the worker, and pull nothing");
});

/** _followExchange over a stand-in exchange that emits as PostInterface does. */
function makeExchange() {
    const listeners = new Map();
    const iface = { on: (type, fn) => listeners.set(type, [...(listeners.get(type) ?? []), fn]) };
    const emit = (type, arg) => (listeners.get(type) ?? []).forEach((fn) => fn(arg));
    const statuses = [];
    const resumes = [];
    const distroReturns = [];
    const self = {
        _iface: iface,
        _setStatus: (s) => statuses.push(s),
        _onExchangeRegistered() {},
        _onPacketsLost() {},
        _onPageResume: (trigger) => resumes.push(trigger),
        _sendDistroNeverLeft: (trigger) => distroReturns.push(trigger),
    };
    compile("_followExchange(iface)", {})(self)(iface);
    return { self, emit, statuses, resumes, distroReturns };
}

test("the exchange coming back resumes the persistent links; its first \"up\" is initialization", () => {
    const x = makeExchange();
    x.emit("up");
    assert.deepEqual(x.resumes, [], "the connection's first up: the registration and the announces drive the start (§5)");
    x.emit("down", "fetch failed");
    assert.deepEqual(x.resumes, [], "going down re-drives nothing");
    x.emit("up");
    assert.deepEqual(x.resumes, ["exchange back"], "back after an outage: the web's interface up-edge (app-links interface_online)");
    assert.deepEqual(x.statuses, ["online", "offline", "online"], "the status dot still follows the exchange");
    x.emit("up");
    assert.deepEqual(x.resumes, ["exchange back"], "an up with no down before it is not a return");
    x.emit("down", "a");
    x.emit("down", "b");
    x.emit("up");
    assert.deepEqual(x.resumes, ["exchange back", "exchange back"], "one resume per return");
    // What is owed to the distro and never left the device while the exchange was down goes at the same event, and at no
    // other: once per return, never at the first up, nor for an up that follows no down (James, 2026-10-06).
    assert.deepEqual(x.distroReturns, x.resumes, "the distro's flush runs at each return and only there");

    // A page opened offline: its first up follows a down, and is still initialization.
    const offline = makeExchange();
    offline.emit("down", "offline");
    offline.emit("up");
    assert.deepEqual(offline.resumes, []);
    assert.deepEqual(offline.distroReturns, [], "nor is it a return for the distro: nothing was sent before the page had a connection");

    // An interface disconnect() stopped is no longer this connection's.
    const stopped = makeExchange();
    stopped.emit("up");
    stopped.emit("down", "x");
    stopped.self._iface = null;
    stopped.emit("up");
    assert.deepEqual(stopped.resumes, []);
    assert.deepEqual(stopped.distroReturns, [], "and sends nothing for the distro");
});

test("the resume path schedules nothing", () => {
    for (const signature of ["_hookPageLifecycle()", "_unhookPageLifecycle()", "_onPageResume(trigger)", "_followExchange(iface)", '_initPropagation(trigger = "announce")']) {
        assert.doesNotMatch(extractMethod(signature), /setTimeout|setInterval/, `${signature}: events, never a clock`);
    }
});
