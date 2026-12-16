// Backup in the web client (RFed-spec-next RFed.md §7; app-links
// APPS-NEW-PROTOCOL-PLAN.md §7, "How each client does it (stage 7)"): the
// shipped methods of app.js run here over scripted RFed nodes of the
// standard, on links that stand in for lib/reticulum's (test_app_source.mjs
// compiles each method out of app.js). What they do on the wire, node by
// node:
//   - the choice of the backup: the node the home node names (/backup)
//     whose announce says backup, never home, kept, let go at `no_backup`;
//   - in step: a link of its own to the backup, a silent hello, the same
//     differences as after a hello at home, nothing pulled, the link closed;
//     one run at a time, a change during a run asking one more;
//   - over: home's link cannot be made, so the held link goes to the backup
//     with an active hello and `since`, the seconds since home was last
//     heard; a refused hello at home is an answer, not a home that is down;
//   - back: home answers again, so the backup gets a silent hello, what it
//     lists as waiting is pulled, the link is closed, and home's run follows;
//   - giving up a node: a hello as it was there, a pull, then /forget, also
//     after a refused hello; the identity removed: /forget at each node;
//   - the Settings: the switch, the field, and what Save does with them.
// A browser is never woken (RFed.md §6: no bridge, no wake address), so no
// wake names either node: the web's events are a start, the page coming
// back and the exchange's return, and an announce of home.
//
// What the run after a hello does at a node is distro_first.test.mjs's;
// here it is recorded ("run at <node>"). lib/rfed_backup.js's own rules are
// rfed_backup.test.mjs's.

import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";

import { Identity, LinkState } from "./lib/reticulum/index.js";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { fromHex, toHex, utf8 } from "./lib/reticulum/bytes.js";
import { addressHexOf, destinationHash, identityHash, nameHash } from "./lib/hashes.js";
import * as Rfed from "./lib/rfed.js";
import { BackupState, NodesHeard, OneRunAtATime, KEY, backupFieldRefusal, homeIsDown, nodeHash } from "./lib/rfed_backup.js";
import { ALICE, DISTRO_APP_DATA_METHODS, compile, constValue, fn, install, keptStampOf, memoryStorage, methodBody, stampEnv, WAIT_BOUND_MS, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const hex = (b) => Buffer.from(b).toString("hex");
/** A value as the link hands it over: packed by the node, decoded by lib/reticulum's msgpack. */
const asSent = (value) => msgpack.decode(msgpack.encode(value));
const HOUR = 3600 * 1000;
const rttMs = fn("rttMs", "link", {});

/**
 * Signatures on their way (lib/reticulum's Identity signs with WebCrypto,
 * whose answer comes from outside the event loop's turns): settle waits for
 * each one, its completion being the event the run goes on from.
 */
let signing = 0;
function counted(identity) {
    const sign = identity.sign.bind(identity);
    identity.sign = (message) => {
        signing++;
        return sign(message).finally(() => { signing--; });
    };
    return identity;
}

/**
 * The stand-in links' own steps on their way (a link coming up, a node's
 * answer, a close), each a turn of the event loop after it was set
 * (setImmediate, which runs in the order it was set): `step(fn)` sets one.
 * A request held at a node's gate is not on its way until the gate opens.
 */
const steps = { set: 0, onTheirWay: 0 };
function step(fn) {
    steps.set++;
    steps.onTheirWay++;
    setImmediate(() => { steps.onTheirWay--; fn(); });
}

/** Let the links' events, the nodes' answers and the promise chains run: until
 *  no step and no signature is on its way, and a turn has passed in which no
 *  new step was set (every promise chain a step or a signature started has run
 *  by then). A real-time bound (WAIT_BOUND_MS) is a failure bound only. */
async function settle() {
    for (const started = Date.now(); ;) {
        const before = steps.set;
        await new Promise((r) => setImmediate(r));
        if (steps.onTheirWay === 0 && signing === 0 && steps.set === before) return;
        assert.ok(Date.now() - started < WAIT_BOUND_MS, `the links' steps and the signatures did not settle within ${WAIT_BOUND_MS / 1000} s (real time)`);
    }
}

/**
 * Compile `signatures` onto `self` over `env` (test_app_source.mjs install),
 * each without the names of `env` it declares itself: a method that has a
 * local of an imported name (_onRfedLinkAnnounce's identityHash) shadows the
 * import there, which a parameter of the same name cannot.
 */
function installOver(self, env, signatures) {
    for (const signature of signatures) {
        let own = env;
        for (;;) {
            try {
                install(self, own, [signature]);
                break;
            } catch (e) {
                const name = /Identifier '([\w$]+)' has already been declared/.exec(e?.message ?? "")?.[1];
                if (!(e instanceof SyntaxError) || !name || !(name in own)) throw e;
                own = Object.fromEntries(Object.entries(own).filter(([key]) => key !== name));
            }
        }
    }
    return self;
}

/** A gate a node's answer waits on until the test opens it. */
function gate() {
    let open;
    const opened = new Promise((resolve) => { open = resolve; });
    return { wait: () => opened, open };
}

const CONSTS = Object.fromEntries([
    "RFED_LINK_IDLE", "RFED_LINK_ESTABLISHING", "RFED_LINK_ESTABLISHED", "RFED_LINK_FAILED",
    "RFED_PERSISTENT_KEYS", "RFED_PENDING_TIMEOUT_MS", "PATH_ANSWER_MS", "RFED_HELLO_RENEW_MS", "RFED_HELLO_PULL_PAGES",
    "RFED_DISTRO_ANNOUNCE_AGAIN_MS",
].map((name) => [name, constValue(name)]));

/** The shipped methods this file runs. */
const METHODS = [
    // the held link at the node in use
    "_ensureRfedLink()", "async _sayHello(link)", "async _rfedHelloAgain(link, trigger)",
    "_onRfedLinkEstablished(key, link, hello)", "_takeHello(link, hello, comingUp)",
    "_onRfedLinkClosed(key, link)", "_redriveRfedLink(key, trigger)", "_rfedPersistentBound(key)",
    "_rfedDeferUntilAnnounce(key, label, run)", "_rfedRunPending(key)", "_waitForRfedService(aspects)",
    "_markRfedServiceReady(aspects, event)", "_catchRfedNodeAnnounce(event)", "_onRfedLinkAnnounce(event)",
    "_getRfedDest()", "_rfedDestOf(node)", "_rfedKeyOf(node)", "_requestPath(hex, what = hex.slice(0, 12))", "_requestPathAgain(hex, what)",
    "async _rfedRequest(path, packedValue)", "async _rfedLinkFor(path)", "_rfedLinkAvailable()", "async _rfedAsk(path, packedValue)",
    "_rfedRefusalClosesLink(read, what)", "_closeRefusedRfedLink(key, what)", "_rfedCarrier()", "_exchangeIsDown()",
    "_askRfedAnnounce(why)", "_onPageResume(trigger)", "_rfedOwn()", ...DISTRO_APP_DATA_METHODS, "_servePushes(link)",
    "async _forgetAtNode(why, pull = true)", "async _pullListedHere(hello)",
    // the backup
    "_rfedNodeInUse()", "_backupNode()", "async _askHomeForBackup(why)", "_takeNamedBackup(entry)", "_backupInUseAtStart()", "backupState()", "_tellBackupState()",
    "_onNodeHeard(node, announce, event)", "_rfedOpening(link)", "_heardHomeOn(link)", "_heardOn(link)", "_backupActivated(node)",
    "_backupOver(why)", "_rfedRetarget(node, why, how = null)", "_usePropagationOf(rfedNode, why)",
    "async _backupBeforeRun(link)", "_backupBack(why)", "_probeHome(trigger)", "_backupInStep(why)",
    "async _runBackupInStep(why)", "async _bringBackupInStep(link, hello, own, backup)", "async _backupRefusedAt(link, backup)",
    "async _giveUpNode(node, why, { active, pull = true })", "async _forgetEverywhere(why)",
    "async _backupSettingsChanged({ home, on, automatic = true, chosen })",
    "async _rfedVisit(node, { active, hello: sayHello = true, why }, body)",
    "async _rfedOn(link, path, packedValue, read = Rfed.readAccepted)", "async _pullWaitingOn(link, hello, node)",
];

/**
 * A scripted network: RFed nodes of the standard (`names`: the first is
 * home), the device's page over them, and links between the two, made by
 * the page's endpoint (`_endpoint.openLink`) as lib/reticulum's are: a
 * link is `pending`, then `active` with its `up` event, and `closed` with
 * its `closed` event and closeReason ({ code, reason, byThisEnd }); its
 * requests' responses come decoded. A node that is down (`node.up =
 * false`) never answers a link request: the link closes on its
 * establishment timeout (code "timeout"), at once here. A node that is up
 * answers each request on a link from the device as the standard says,
 * keeping the device's registration there (active or silent, its channels
 * with their wake flags, its Distros and whether it holds their announce,
 * its relays) and what waits for it (channel posts, Distro messages, LXMF
 * held). `node.gate[path]` holds a request until the test opens it;
 * `node.refuse[path]` refuses it with a reason. The endpoint knows a node's
 * rfed.link once its announce is heard (`hear`).
 *
 * The Distro is Alice, whose network stamp is kept unless `stamped` is false.
 *
 * `wire` is what happened, in order: "<node> link" (a link made to it),
 * "<node> /path [value]" (each request it took), "<node> closed" (a link to
 * it closed by the device), "run at <node>" (the run after a hello).
 */
async function network({ names = ["home", "b", "c"], channels = ["aa", "ab"], distro = true, stamped = true, held = true } = {}) {
    const wire = [];
    const storage = memoryStorage();
    const clock = { now: 1_800_000_000_000 };
    const logged = { log: [], warn: [], error: [] };
    const say = (level) => (...args) => logged[level].push(args.map(String).join(" "));
    const console_ = { log: say("log"), warn: say("warn"), error: say("error") };
    const events = [];
    const Harness = { event: (kind, detail) => events.push([kind, detail]), error() {} };

    const nodes = new Map();
    for (const name of names) {
        const identity = await Identity.create();
        nodes.set(name, {
            name, identity, hash: identity.hashHex, up: true, takesBackups: true,
            registration: null, waiting: { channels: new Map(), distro: [] }, lxmfHeld: 0,
            gate: {}, refuse: {}, named: null,
        });
    }
    const byHash = (h) => [...nodes.values()].find((n) => n.hash === h);
    const nameOf = (h) => byHash(h)?.name ?? String(h).slice(0, 8);
    // An rfed.link address back to its node.
    const byLinkAddress = (address) => [...nodes.values()].find((n) => Rfed.linkAddress(n.hash) === address) ?? null;

    // The device: its identity, its Distro, its channels (hashes of 16 bytes).
    const me = counted(await Identity.create());
    const distroIdentity = counted(await Identity.fromPrivateKey(fromHex(ALICE.privateKey)));
    const D = Rfed.distroAddress(distroIdentity.hash);
    if (stamped) storage.sSet("distro_announce_stamp", keptStampOf(ALICE));
    const channelHash = (name) => name.repeat(16);
    const channelRows = channels.map((name) => ({ channelName: `#${name}`, channelHash: channelHash(name), isSubscribed: true }));
    const ChannelStore = {
        getAll: () => channelRows.slice(),
        getByHash: (h) => channelRows.find((c) => c.channelHash === h) ?? null,
        moveToNode: () => 0,
    };
    const DistroManager = distro
        ? { has: true, identity: distroIdentity, hash: distroIdentity.hashHex, lxmfDeliveryHash: D }
        : { has: false, identity: null, hash: null, lxmfDeliveryHash: null };

    /** What the node says to each request (RFed.md §3.2, §3.3). */
    const answer = (node, path, value) => {
        if (node.refuse[path]) return [false, node.refuse[path]];
        const reg = node.registration;
        switch (path) {
            case "/hello": {
                const [active] = value;
                if (!active && !node.takesBackups) return [false, "no_backup"];
                node.registration ??= { channels: new Map(), distros: new Map(), relays: [] };
                node.registration.active = active;
                const r = node.registration;
                const waiting = [...node.waiting.channels].filter(([, posts]) => posts.length).map(([c, posts]) => [Buffer.from(c, "hex"), posts.length]);
                if (node.waiting.distro.length) waiting.push([Buffer.from(D, "hex"), node.waiting.distro.length]);
                return [true,
                    [...r.channels].map(([c, w]) => [Buffer.from(c, "hex"), w]),
                    [...r.distros].map(([d, holds]) => [Buffer.from(d, "hex"), holds]),
                    r.relays.map(([w, b]) => [Buffer.from(w, "hex"), b === null ? null : Buffer.from(b, "hex")]),
                    waiting, node.lxmfHeld, null];
            }
            case "/forget":
                node.registration = null;
                return [true];
            case "/channel/pull": {
                const posts = node.waiting.channels.get(hex(value)) ?? [];
                node.waiting.channels.set(hex(value), []);
                return [true, posts.map((p) => Buffer.from(p)), false];
            }
            case "/distro/pull": {
                const messages = node.waiting.distro.splice(0);
                return [true, messages.map((m) => Buffer.concat([Buffer.from(D, "hex"), Buffer.from(m)])), false];
            }
        }
        if (!reg) return [false, "no_hello"];
        switch (path) {
            case "/channel/subscribe": reg.channels.set(hex(value[0]), value[1]); return [true];
            case "/channel/unsubscribe": reg.channels.delete(hex(value)); return [true];
            case "/distro/register": reg.distros.set(Rfed.distroAddress(identityHash(value[0])), false); return [true];
            case "/distro/announce": reg.distros.set(D, true); return [true];
            case "/distro/unregister": reg.distros.delete(hex(value)); return [true];
            case "/notify/unregister": reg.relays = reg.relays.filter(([w]) => w !== hex(value[0])); return [true];
            // RFed.md §7.2: the node it names (`node.named`), by its link address; nil: none.
            case "/backup": return [true, node.named ? Buffer.from(Rfed.linkAddress(nodes.get(node.named).hash), "hex") : null];
        }
        return [false, "invalid"];
    };
    /** How a request reads on the wire. */
    const label = (path, value) => {
        if (path === "/hello") return `/hello [${value[0]}, ${value[1] === null ? "nil" : value[1]}]`;
        if (path === "/channel/subscribe") return `/channel/subscribe ${hex(value[0]).slice(0, 2)}${value[1] ? " wake" : ""}`;
        if (path === "/channel/unsubscribe" || path === "/channel/pull") return `${path} ${hex(value).slice(0, 2)}`;
        return path;
    };
    /** A response that failed at once (lib/reticulum: a request on a link that is not up). */
    const failed = (why) => {
        const response = Promise.reject(new Error(why));
        response.catch(() => {});
        return { response };
    };

    let linkIds = 0;
    const links = [];
    const net = { exchangeLoses: false };
    /** A link from the device to `node`, with lib/reticulum's Link shape. */
    class FakeLink {
        constructor(node, options) {
            this.node = node;
            this.options = options;
            this.state = LinkState.PENDING;
            this.rtt = 0.005;
            this.idHex = (++linkIds).toString(16).padStart(32, "0");
            this.closeReason = null;
            this.identified = null;
            this.handlers = new Map();
            this._listeners = new Map();
            this._pending = new Set();
            this._closing = false;
            this.established = new Promise((resolve, reject) => { this._up = resolve; this._notUp = reject; });
            this.established.catch(() => {});
            links.push(this);
            wire.push(`${node.name} link`);
            step(() => {
                if (this.state !== LinkState.PENDING) return;
                // The exchange that carried the link request failed: the
                // interface reports the request lost, and lib/reticulum
                // fails the attempt at once (link.js, §8.9).
                if (net.exchangeLoses) return this._teardown("lost", "the link request was reported lost");
                if (!node.up) return this._teardown("timeout", "no valid proof came within 12 s");
                this.state = LinkState.ACTIVE;
                this._up();
                this.emit("up");
            });
        }
        on(event, fn) { (this._listeners.get(event) ?? this._listeners.set(event, []).get(event)).push(fn); }
        emit(event, arg) { for (const fn of this._listeners.get(event) ?? []) fn(arg); }
        identify(identity) {
            this.identified = identity;
            return Promise.resolve();
        }
        handle(path, handler) {
            this.handlers.set(path, handler);
            return Promise.resolve();
        }
        request(path, data) {
            if (this.state !== LinkState.ACTIVE || this._closing) return failed("the link is not up");
            const node = this.node;
            const value = msgpack.decode(data.bytes);
            wire.push(`${node.name} ${label(path, value)}`);
            const pending = {};
            const response = new Promise((resolve, reject) => Object.assign(pending, { resolve, reject }));
            response.catch(() => {});
            this._pending.add(pending);
            (async () => {
                await (node.gate[path]?.wait() ?? null);
                await new Promise((r) => step(r));
                if (this.state !== LinkState.ACTIVE || !node.up) return;
                const given = answer(node, path, value);
                this._pending.delete(pending);
                pending.resolve({ data: asSent(given) });
            })();
            return { response };
        }
        /** Closed by the device: lib/reticulum closes in its endpoint's
         *  queue, so the state changes after this step. */
        close() {
            if (this.state === LinkState.CLOSED || this._closing) return Promise.resolve();
            this._closing = true;
            wire.push(`${this.node.name} closed`);
            return new Promise((resolve) => step(() => {
                this._teardown("closed", "closed by this end", true);
                resolve();
            }));
        }
        /** The node is gone: the link closes under the device (the node's LINKCLOSE). */
        _closed() {
            this._teardown("closed", "closed by the other end");
        }
        _teardown(code, reason, byThisEnd = false) {
            if (this.state === LinkState.CLOSED) return;
            const wasUp = this.state !== LinkState.PENDING;
            this.state = LinkState.CLOSED;
            this.closeReason = { code, reason, byThisEnd };
            for (const { reject } of this._pending) reject(new Error(`the link closed: ${reason}`));
            this._pending.clear();
            this.emit("closed", { code, reason });
            if (!wasUp) this._notUp(new Error(reason));
        }
    }

    // The page's endpoint: the rfed.link of each node whose announce it took in.
    const taught = new Set();
    const pathRequests = [];
    const endpoint = {
        known: (hash) => (taught.has(toHex(hash)) ? { hash: fromHex(toHex(hash)), hashHex: toHex(hash) } : null),
        openLink: (hash, options) => {
            const node = byLinkAddress(toHex(hash));
            assert.ok(node, `a link to ${toHex(hash)}, which is no node's rfed.link`);
            return new FakeLink(node, options);
        },
        requestPath: async (hash) => { pathRequests.push(nameOf(byLinkAddress(toHex(hash))?.hash ?? toHex(hash))); },
        // §2.7: the round trip of the link to the RFed node, each time it comes up.
        setConnectionRoundTrip() {},
    };
    const exchange = { isDown: false };
    const lxmfPropagation = [];
    const self = {
        _endpoint: endpoint,
        _iface: exchange,
        _cfg: {
            rfedNodeHash: nodes.get(names[0]).hash, rfedNodePubKey: "", lxmfPropagationOverride: "",
            propagationNodeHash: Rfed.propagationAddress(nodes.get(names[0]).hash), propagationNodePubKey: "",
        },
        _backup: new BackupState({ get: storage.sGet, set: storage.sSet, now: () => clock.now }),
        _nodesHeard: new NodesHeard(),
        _rfedOpenings: new WeakMap(), _rfedVisits: new Set(), _backupRefused: new Set(), _homeLinks: new WeakSet(),
        _rfedUsing: null, _backupNamed: null, _backupAsking: false, _homeAnswered: false, _rfedProbe: null, _backupBackRun: null,
        _backupInStepRuns: null, _backupInStepWaits: null,
        _rfedLinks: new Map(), _rfedLinkPromises: new Map(), _rfedLinkState: new Map(), _rfedPending: new Map(),
        _pathAskedAt: new Map(), _rfedServiceReady: new Set(), _rfedServiceWaiters: new Map(), _rfedReopenArmed: new Set(), _rfedLinkGeneration: 0,
        _rfedSubscriptionPromises: new Map(), _rfedHello: null, _rfedHelloRun: null, _rfedHelloParked: null,
        _rfedHelloAgainInFlight: null, _rfedForgetting: null, _rfedNode: null, _rfedLxmfTerms: null,
        _distroUploads: { cut() {} },
        // lib/lxmf's client: the propagation node it is told to use.
        _lxmf: { setPropagationNode: async (hash) => { lxmfPropagation.push(toHex(hash)); } },
        _propagationPathRequested: true, _onStatus: [], _status: "online",
        // What the run after a hello does is distro_first.test.mjs's: recorded here.
        _runAfterHello: async (link) => { wire.push(`run at ${link.node.name}`); },
        _onRfedLinkPush() {},
        _sendDistroOutbox() {},
        _requestRfedServicePaths() {},
        _requestPropagationPath() { wire.push("the propagation node's path asked for"); },
        _initPropagation() {},
        _fetchPropagatedMessages: async () => { wire.push("lxmf /get"); },
        _handleDistroBlob: (h, blob) => { handled.push(Buffer.from(blob).subarray(16).toString()); return true; },
        _handleChannelPacket: (data) => { posts.push(Buffer.from(data).subarray(16).toString()); return true; },
    };
    const handled = [];
    const posts = [];
    const env = {
        ...CONSTS, ...stampEnv(), Rfed, LinkState, msgpack, Buffer, rttMs, identityHash, destinationHash,
        IdMgr: { has: true, id: me }, ActiveTab: { held }, DistroManager, ChannelStore, OwnNames: { announce: null },
        sGet: storage.sGet, sSet: storage.sSet, Harness, console: console_, Date: { now: () => clock.now },
        OneRunAtATime, homeIsDown, RFED_LINK_MAX_REQUEST_SIZE: 1_000_129,
    };
    installOver(self, env, METHODS);

    /** `name`'s rfed.link announce heard, `hops` away (null: no path held):
     *  the endpoint takes it in, and hands it to the page (_onAnnounce). */
    const hear = (name, hops = 1, { backup = true, version = 3 } = {}) => {
        const node = nodes.get(name);
        const appData = version === 3
            ? msgpack.encode([utf8(name), null, 3, backup])
            : msgpack.encode([utf8(name), null, version, 16, 256]);
        const address = Rfed.linkAddress(node.hash);
        taught.add(address);
        self._onRfedLinkAnnounce({ announce: {
            destinationHash: fromHex(address), nameHash: nameHash("rfed.link"), identity: node.identity,
            publicKey: node.identity.publicKey, appData, hops,
        } });
    };
    /** The node's queue for this device. */
    const queue = (name, { channel, posts: given = [], distro: messages = [], lxmf = 0 } = {}) => {
        const node = nodes.get(name);
        if (channel) node.waiting.channels.set(channelHash(channel), [...(node.waiting.channels.get(channelHash(channel)) ?? []), ...given]);
        node.waiting.distro.push(...messages);
        node.lxmfHeld += lxmf;
    };
    /** At node `name`: what the wire took there, in order. */
    const at = (name) => wire.filter((w) => w.startsWith(`${name} `)).map((w) => w.slice(name.length + 1));
    return {
        self, env, net, wire, nodes, node: (name) => nodes.get(name), hear, queue, at, links, storage, clock, logged, events,
        pathRequests, exchange, handled, posts, D, channelHash, channelRows, ChannelStore, DistroManager, me, lxmfPropagation,
        home: () => nodes.get(names[0]),
    };
}

/** A page whose held link is up at home, its hello accepted and its run done. */
async function upAtHome(n, { hops = 0 } = {}) {
    n.hear(n.home().name, hops);
    await settle();
    assert.equal(n.self._rfedCarrier()?.node, n.home(), "the held link is up at home");
}

// ── The backup node the home node names (RFed.md §7.3, item 25) ──────────

test("the backup is the node the home node names at the first hello it accepts on a connection (/backup): taken, brought in step, kept", async () => {
    const n = await network({ names: ["home", "b", "c"] });
    n.node("home").named = "c";
    n.hear("b", 1);
    n.hear("c", 2);
    assert.equal(n.self._backup.auto, null, "heard, but none named until home is asked");
    await upAtHome(n);
    await settle();
    assert.deepEqual(n.at("home").filter((w) => w === "/backup"), ["/backup"], "home asked, after the hello it accepted");
    assert.equal(n.self._backup.auto, n.node("c").hash, "the node it named is the backup, kept");
    assert.deepEqual(n.at("c").slice(0, 2), ["link", "/hello [false, nil]"], "and brought in step with a silent hello");
    assert.deepEqual(n.at("b"), [], "nothing at the others, nearer as they are");
    assert.ok(n.events.some(([kind, d]) => kind === "rfed-backup-chosen" && d.node === n.node("c").hash.slice(0, 8)));
    await n.self._rfedHelloAgain(n.self._rfedCarrier(), "another hello on the same connection");
    await settle();
    assert.deepEqual(n.at("home").filter((w) => w === "/backup"), ["/backup"], "asked once on a connection");
});

test("a node the home node names before its announce is heard: its path is asked for, and its announce makes it the backup", async () => {
    const n = await network({ names: ["home", "b"] });
    n.node("home").named = "b";
    await upAtHome(n);
    await settle();
    assert.equal(n.self._backup.auto, null, "not the backup before its announce is heard");
    assert.ok(n.pathRequests.includes("b"), "its rfed.link's path asked for");
    n.hear("b", 4);
    await settle();
    assert.equal(n.self._backup.auto, n.node("b").hash, "its announce makes it the backup");
    assert.deepEqual(n.at("b").slice(0, 2), ["link", "/hello [false, nil]"], "brought in step");
});

test("the node named is taken only when it is of version 3, takes backups and is not home; none named leaves none; off, home is not asked", async () => {
    const cases = [
        [(n) => { n.node("home").named = "b"; n.hear("b", 1, { version: 2 }); }, "a node of another version"],
        [(n) => { n.node("home").named = "b"; n.hear("b", 1, { backup: false }); }, "a node whose announce says no backup"],
        [(n) => { n.node("home").named = "home"; }, "home itself"],
    ];
    for (const [set, why] of cases) {
        const n = await network({ names: ["home", "b"] });
        set(n);
        await upAtHome(n);
        await settle();
        assert.equal(n.self._backup.auto, null, `${why} is not taken`);
        assert.deepEqual(n.at("b").filter((w) => w.startsWith("/hello")), [], `${why}: nothing said at b`);
    }
    const none = await network({ names: ["home", "b"] });
    await upAtHome(none);
    await settle();
    assert.deepEqual(none.at("home").filter((w) => w === "/backup"), ["/backup"]);
    assert.equal(none.self._backup.auto, null, "home names none: none, until the next connection asks again");
    assert.ok(none.events.some(([kind, d]) => kind === "rfed-backup-named" && d.node === null));
    for (const off of [(b) => b.setOn(false), (b) => b.setAutomatic(false)]) {
        const m = await network({ names: ["home", "b"] });
        m.node("home").named = "b";
        off(m.self._backup);
        await upAtHome(m);
        await settle();
        assert.deepEqual(m.at("home").filter((w) => w === "/backup"), [], "backup or the automatic choice off: home is not asked");
    }
});

test("no_backup: the node named is given up (/forget on the same link) and let go; not taken again in this connection", async () => {
    const n = await network({ names: ["home", "b"] });
    n.node("home").named = "b";
    n.hear("b", 1);
    n.node("b").takesBackups = false;
    await upAtHome(n);
    await settle();
    assert.deepEqual(n.at("b"), ["link", "/hello [false, nil]", "/forget", "closed"],
        "its silent hello refused no_backup (RFed.md §7.1): /forget, which a node takes before any hello is accepted (§3.1), then the link closed");
    assert.equal(n.self._backup.auto, null, "let go");
    assert.ok(n.self._backupRefused.has(n.node("b").hash), "not taken again in this connection");
    assert.ok(n.events.some(([kind]) => kind === "rfed-backup-refused"));
    // Its announce saying it takes backups again lets it be named again.
    n.hear("b", 1, { backup: true });
    assert.equal(n.self._backupRefused.has(n.node("b").hash), false);
});

// ── In step ─────────────────────────────────────────────────────────────────

test("in step: a link of its own to the backup, a silent hello, the same differences as at home, nothing pulled, the link closed", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa", "ab"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    // What the backup holds: a channel this device left, and what waits there.
    n.node("b").registration = { channels: new Map([["cc".repeat(16), false]]), distros: new Map(), relays: [["77".repeat(16), null]] };
    n.queue("b", { channel: "aa", posts: ["waits at the backup"], distro: ["for the Distro"], lxmf: 2 });
    await upAtHome(n);
    assert.deepEqual(n.at("b"), [
        "link",
        "/hello [false, nil]",
        "/distro/register",
        "/distro/announce",
        "/notify/unregister",
        "/channel/unsubscribe cc",
        "/channel/subscribe aa",
        "/channel/subscribe ab",
        "closed",
    ], "the Distro, the relays, then the channels, each with its wake flag (false: a browser is never woken); no pull, though the answer lists what waits");
    assert.equal(n.node("b").registration.active, false, "the registration there is silent (RFed.md §7.1)");
    assert.equal(n.links.find((l) => l.node === n.node("b")).identified, n.me, "Reticulum's identify as this device before the hello (§3.1)");
    assert.deepEqual([n.handled, n.posts], [[], []], "nothing pulled at the backup");
    const brought = n.storage.sGet(KEY.BROUGHT);
    assert.equal(brought.node, n.node("b").hash);
    assert.deepEqual(brought.channels, [["aa".repeat(16), false], ["ab".repeat(16), false]]);
    assert.deepEqual(brought.distros, [n.D]);
    assert.equal(brought.at, n.clock.now, "with that hello's time");
    assert.ok(n.events.some(([kind]) => kind === "rfed-backup-in-step"));

    // Nothing differs and that hello is not a day old: no link.
    const before = n.wire.length;
    await n.self._backupInStep("a hello at home");
    assert.equal(n.wire.length, before, "nothing to bring");
    // A day on: brought in step again, which renews what is registered there (§10).
    n.clock.now += 24 * HOUR;
    await n.self._backupInStep("a hello at home");
    assert.deepEqual(n.at("b").slice(9), ["link", "/hello [false, nil]", "/distro/announce", "closed"],
        "the hello, and the Distro's announce a day after the last one there (RFed.md §5.2); nothing else differs");
});

test("in step before the Distro's network stamp is made: no announce there, and the round counts as done; it goes, with its stamp, the next time the backup is brought in step", async () => {
    // The backup holds no registration of the Distro, or one with an announce an earlier version handed in, without a stamp.
    for (const earlier of [null, "93c0c091ccd0"]) {
        const n = await network({ names: ["home", "b"], channels: ["aa"], stamped: false });
        n.self._backup.setAutomatic(false);
        n.self._backup.setChosen(n.node("b").hash);
        if (earlier) {
            n.self._backup.setDistroAnnounced(n.node("b").hash, n.D, earlier);
            n.node("b").registration = { channels: new Map(), distros: new Map([[n.D, true]]), relays: [] };
        }
        n.hear("b", 1);
        await upAtHome(n);
        const first = ["link", "/hello [false, nil]", ...(earlier ? [] : ["/distro/register"]), "/channel/subscribe aa", "closed"];
        assert.deepEqual(n.at("b"), first);
        assert.equal(n.storage.sGet(KEY.BROUGHT).at, n.clock.now, "in step");
        assert.equal(n.storage.sGet(KEY.DISTRO_ANNOUNCED)?.appData ?? null, earlier, "no announce kept as handed in");

        // The stamp made, nothing else changed: no link for it alone.
        n.storage.sSet("distro_announce_stamp", keptStampOf(ALICE));
        await n.self._backupInStep("a hello at home");
        assert.deepEqual(n.at("b"), first);
        n.channelRows.push({ channelName: "#ba", channelHash: "ba".repeat(16), isSubscribed: true });
        await n.self._backupInStep("this device's channels changed");
        assert.deepEqual(n.at("b").slice(first.length), ["link", "/hello [false, nil]", "/distro/announce", "/channel/subscribe ba", "closed"]);
        assert.equal(n.storage.sGet(KEY.DISTRO_ANNOUNCED).appData, `93c0c091ccd0c100${ALICE.stamp}0000`);
    }
});

test("in step, one run at a time: a change during a run asks one more after it, and the asks meanwhile are that one", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    const held = gate();
    n.node("b").gate["/hello"] = held;
    await upAtHome(n);
    assert.deepEqual(n.at("b"), ["link", "/hello [false, nil]"], "the first run waits on the backup's answer");
    // Two channels joined while it runs (ChannelStore's change listeners ask).
    n.channelRows.push({ channelName: "#ba", channelHash: "ba".repeat(16), isSubscribed: true });
    n.self._backupInStep("this device's channels changed");
    n.channelRows.push({ channelName: "#bb", channelHash: "bb".repeat(16), isSubscribed: true });
    n.self._backupInStep("this device's channels changed");
    await settle();
    assert.equal(n.at("b").filter((w) => w === "link").length, 1, "never two runs at once");
    delete n.node("b").gate["/hello"];
    held.open();
    await settle();
    assert.deepEqual(n.at("b"), [
        "link", "/hello [false, nil]", "/channel/subscribe aa", "closed",
        "link", "/hello [false, nil]", "/channel/subscribe ba", "/channel/subscribe bb", "closed",
    ], "the first run brought what it read when it began; one more run brought both changes");
});

test("in step waits for the backup's announce when it is not heard yet: its announce is the event, and the network is asked for it", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    await upAtHome(n);
    assert.deepEqual(n.at("b"), [], "no key, no version 3 heard: no link");
    assert.ok(n.pathRequests.includes("b"), "its rfed.link announce is asked for");
    n.hear("b", 2);
    await settle();
    assert.deepEqual(n.at("b"), ["link", "/hello [false, nil]", "/channel/subscribe aa", "closed"]);
    assert.equal(n.self._backup.publicKey(n.node("b").hash), toHex(n.node("b").identity.publicKey), "its key kept across restarts");
});

test("no in step while the backup is the node in use: what changes goes to it then as to home", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.self._backup.setActivated(n.node("b").hash);
    n.self._rfedUsing = n.node("b").hash;
    n.hear("b", 1);
    await settle();
    const linksToB = () => n.at("b").filter((w) => w === "link").length;
    assert.equal(linksToB(), 1, "the held link at the backup");
    await n.self._backupInStep("this device's channels changed");
    assert.equal(linksToB(), 1, "no link of its own beside it: a second hello there would close the held link (RFed.md §3.2)");
});

// ── Over ────────────────────────────────────────────────────────────────────

test("over: home's link cannot be made, so the held link goes to the backup with an active hello and since, the seconds since home was last heard", async () => {
    const n = await network({ names: ["home", "b"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    await upAtHome(n);
    const lastHeard = n.storage.sGet(KEY.HOME_HEARD);
    assert.equal(lastHeard.node, n.home().hash, "every answer and push on the link at home is this device hearing from home");
    // Home goes down: its link closes under the device, and the one re-open
    // never comes up (the node's LINKCLOSE, then no link proof).
    n.clock.now += 90_400;
    n.home().up = false;
    n.self._rfedCarrier()._closed();
    await settle();
    const atB = n.at("b");
    const activation = atB.lastIndexOf("/hello [true, 91]");
    assert.notEqual(activation, -1, `the backup's hello: active, since = 90.4 s rounded up (the wire at b: ${atB.join(", ")})`);
    assert.equal(atB[activation - 1], "link", "on the held link, now at the backup");
    assert.equal(n.self._rfedNodeInUse(), n.node("b").hash, "the backup is the node in use");
    assert.equal(n.self._backup.activated, n.node("b").hash, "recorded activated, across restarts");
    assert.equal(n.node("b").registration.active, true);
    assert.equal(n.wire.at(-1), "run at b", "the whole run after a hello there");
    assert.equal(n.self._cfg.propagationNodeHash, Rfed.propagationAddress(n.node("b").hash), "LXMF goes to the backup's lxmf.propagation");
    assert.equal(n.lxmfPropagation.at(-1), Rfed.propagationAddress(n.node("b").hash), "and lib/lxmf's client is told so");
    assert.ok(n.events.some(([kind, d]) => kind === "rfed-backup-over" && d.since === 91));
    // Said again on that link, the hello says nil: since goes only with the hello that activates (§3.2).
    await n.self._rfedHelloAgain(n.self._rfedCarrier(), "page resume");
    assert.equal(n.at("b").at(-1), "/hello [true, nil]");
});

test("over while a link of its own to the backup is open (in step): it is let go first, so the held link is the device's one link there", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    const held = gate();
    n.node("b").gate["/channel/subscribe"] = held;
    await upAtHome(n);
    assert.deepEqual(n.at("b"), ["link", "/hello [false, nil]", "/channel/subscribe aa"], "in step, waiting on the backup's answer");
    delete n.node("b").gate["/channel/subscribe"];
    n.home().up = false;
    n.self._rfedCarrier()._closed();
    await settle();
    held.open();
    await settle();
    assert.deepEqual(n.at("b"), ["link", "/hello [false, nil]", "/channel/subscribe aa", "closed", "link", "/hello [true, 0]"],
        "the link of its own closed as the held link goes there, before the held link's active hello (home heard just now: since 0)");
    assert.equal(n.node("b").registration.active, true, "and the registration there is active: no silent hello came after it");
    assert.equal(n.storage.sGet(KEY.BROUGHT), null, "the run cut short records nothing brought");
});

test("over: since is nil when home was never heard, and a backup activated already says nil again", async () => {
    const n = await network({ names: ["home", "b"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    n.home().up = false;
    n.hear("home", 0);
    await settle();
    assert.ok(n.at("b").includes("/hello [true, nil]"), `nothing to catch up on: nil (the wire at b: ${n.at("b").join(", ")})`);
    assert.equal(n.self._backup.activated, n.node("b").hash);
});

test("a refused hello at home is an answer, not a home that is down: no switch over", async () => {
    const n = await network({ names: ["home", "b"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    n.home().refuse["/hello"] = "invalid";
    n.hear("home", 0);
    await settle();
    assert.deepEqual(n.at("home"), ["link", "/hello [true, nil]", "closed"], "the refused hello closes the link (§3.1)");
    assert.deepEqual(n.at("b"), [], "the backup is not linked");
    assert.equal(n.self._rfedUsing, null);
    assert.equal(n.self._backup.activated, null);
});

test("an attempt this device's own exchange lost says nothing of home: no switch over", async () => {
    const n = await network({ names: ["home", "b"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    n.home().up = false;
    // The exchange that carried the link request failed: the interface
    // reports the request lost, and lib/reticulum closes the attempt at once
    // (closeReason code "lost", link.js §8.9). The exchange is not down.
    n.net.exchangeLoses = true;
    n.hear("home", 0);
    await settle();
    n.net.exchangeLoses = false;
    assert.equal(n.links[0].closeReason?.code, "lost", "the attempt at home closed as lib/reticulum closes a link request lost");
    assert.deepEqual(n.at("b"), [], "the exchange's return re-drives home's link: it is not home that is down");
    assert.equal(n.self._rfedUsing, null);
});

test("home and the backup both down: one attempt at each, then nothing until the next event (no attempt follows a failure)", async () => {
    const n = await network({ names: ["home", "b"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    n.home().up = false;
    n.node("b").up = false;
    n.hear("home", 0);
    await settle();
    assert.deepEqual([n.at("home"), n.at("b")], [["link"], ["link"]], "home, then the backup: each never came up");
    assert.equal(n.self._rfedUsing, null, "the held link goes back to home, for the next event");
    assert.equal(n.self._backup.activated, null);
    await settle();
    assert.deepEqual([n.at("home"), n.at("b")], [["link"], ["link"]], "and nothing more on its own");
});

// ── Back ────────────────────────────────────────────────────────────────────

/** A page whose held link is up at the backup b, activated there. */
async function upAtBackup(n) {
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.self._backup.setActivated(n.node("b").hash);
    n.self._rfedUsing = n.self._backupInUseAtStart();
    assert.equal(n.self._rfedUsing, n.node("b").hash, "at a start while the backup is activated, it is the node in use");
    n.hear("b", 1);
    await settle();
    assert.equal(n.self._rfedCarrier()?.node, n.node("b"));
    assert.deepEqual(n.at("b"), ["link", "/hello [true, nil]"], "an active hello: the backup activated already says nil");
    assert.ok(n.wire.includes("run at b"), "and the run after it there");
}

test("back: at the first hello home accepts, the backup gets a silent hello on its link, what it lists as waiting is pulled, the link is closed and the backup recorded silent; then home's run", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"] });
    await upAtBackup(n);
    n.queue("b", { channel: "aa", posts: ["arrived at the backup"], distro: ["a sibling's message"] });
    // Each announce of home links home again (the plan's §7).
    n.hear("home", 0);
    await settle();
    assert.deepEqual(n.at("b").slice(2, 6), ["/hello [false, nil]", "/distro/pull", "/channel/pull aa", "closed"],
        "on the link held there: silent first, so nothing more is queued at the backup; then what waits; then closed");
    assert.deepEqual(n.at("b").slice(6, 8), ["link", "/hello [false, nil]"], "then the backup brought in step, silent");
    assert.deepEqual([n.handled, n.posts], [["a sibling's message"], ["arrived at the backup"]]);
    assert.equal(n.node("b").registration.active, false, "silent again at the backup (RFed.md §7.2)");
    assert.equal(n.self._backup.activated, null, "recorded silent");
    assert.equal(n.self._rfedNodeInUse(), n.home().hash, "home is the node in use again");
    assert.equal(n.self._rfedCarrier()?.node, n.home(), "the held link is up at home");
    const home = n.at("home");
    assert.deepEqual(home.slice(0, 2), ["link", "/hello [true, nil]"], "home linked again, with an active hello");
    assert.deepEqual([home.filter((w) => w === "link").length, home.filter((w) => w === "/hello [true, nil]").length, home.filter((w) => w === "closed").length],
        [2, 2, 1], "then the held link there, with its own hello; the link of its own closed once the switch back is done");
    const order = (w) => n.wire.indexOf(w);
    assert.ok(order("b closed") < order("run at home"), "the switch back goes before home's run: what waited at the backup is in first");
    assert.equal(n.self._cfg.propagationNodeHash, Rfed.propagationAddress(n.home().hash), "LXMF follows home again");
    assert.ok(n.events.some(([kind]) => kind === "rfed-backup-back"));
});

test("back with the held link at the backup down: a link of its own to the backup for the silent hello and the pull", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.self._backup.setActivated(n.node("b").hash);
    n.hear("b", 1);
    n.queue("b", { channel: "aa", posts: ["waited"] });
    // The held link at home (the backup's attempt had failed, so home is the
    // node in use) accepts its hello while the backup is still activated.
    await upAtHome(n);
    assert.deepEqual(n.at("b").slice(0, 4), ["link", "/hello [false, nil]", "/channel/pull aa", "closed"]);
    assert.equal(n.self._backup.activated, null);
    assert.ok(n.wire.indexOf("b closed") < n.wire.indexOf("run at home"), "before home's run");
});

test("a page resume while the backup is in use links home again; home still down leaves the backup in use", async () => {
    const n = await network({ names: ["home", "b"] });
    await upAtBackup(n);
    n.home().up = false;
    n.hear("home", 0);
    await settle();
    assert.deepEqual(n.at("home"), ["link"], "home linked again on its announce, and the link never came up");
    n.self._onPageResume("visible");
    await settle();
    assert.deepEqual(n.at("home"), ["link", "link"], "and again at the page's resume");
    assert.equal(n.self._rfedNodeInUse(), n.node("b").hash, "the backup stays in use");
    assert.equal(n.self._backup.activated, n.node("b").hash);
    assert.ok(n.logged.log.some((l) => l.includes("could not be linked (visible): the backup stays in use")));
});

// ── Giving up a node ────────────────────────────────────────────────────────

test("giving up the backup (switched off): a hello there as it was, what waits pulled, then /forget; also when the hello is refused", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    await upAtHome(n);
    n.queue("b", { channel: "aa", posts: ["left at the backup"] });
    const start = n.at("b").length;
    await n.self._backupSettingsChanged({ home: n.home().hash, on: false, chosen: n.node("b").hash });
    assert.deepEqual(n.at("b").slice(start), ["link", "/hello [false, nil]", "/channel/pull aa", "/forget", "closed"],
        "silent, as it was there; what waited pulled; then forgotten (RFed.md §3.6)");
    assert.deepEqual(n.posts, ["left at the backup"]);
    assert.equal(n.node("b").registration, null);
    assert.equal(n.self._backup.on, false, "the change is kept once the node was told");

    // A node that refuses the hello is told to forget all the same.
    const m = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    m.self._backup.setAutomatic(false);
    m.self._backup.setChosen(m.node("b").hash);
    m.hear("b", 1);
    await upAtHome(m);
    m.node("b").refuse["/hello"] = "invalid";
    const from = m.at("b").length;
    await m.self._backupSettingsChanged({ home: m.home().hash, on: true, chosen: null });
    assert.deepEqual(m.at("b").slice(from), ["link", "/hello [false, nil]", "/forget", "closed"], "another one chosen (automatic): the user's is given up");
});

test("giving up the backup while it is the node in use: the held link goes home, and the hello there is active, as it was", async () => {
    const n = await network({ names: ["home", "b"], distro: false, channels: [] });
    await upAtBackup(n);
    await n.self._backupSettingsChanged({ home: n.home().hash, on: false, chosen: n.node("b").hash });
    assert.deepEqual(n.at("b").slice(2), ["/hello [true, nil]", "/forget", "closed"], "on the link held there");
    assert.equal(n.self._rfedUsing, null, "home is the node in use");
    assert.equal(n.self._backup.activated, null, "and nothing is activated any more");
});

test("the identity removed: /forget at home and at the backup, in place of a hello there, nothing pulled", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"] });
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.hear("b", 1);
    await upAtHome(n);
    n.queue("b", { channel: "aa", posts: ["not pulled"] });
    const fromHome = n.at("home").length;
    const fromB = n.at("b").length;
    assert.equal(await n.self._forgetEverywhere("the identity is removed"), true);
    assert.deepEqual(n.at("home").slice(fromHome), ["/forget"], "on the held link at home");
    assert.deepEqual(n.at("b").slice(fromB), ["link", "/forget", "closed"], "/forget in place of the hello (RFed.md §3.1 item 1)");
    assert.deepEqual(n.posts, []);
});

test("home given up while the backup is in use: home gets a link of its own, an active hello, a pull, then /forget", async () => {
    const n = await network({ names: ["home", "b"], channels: ["aa"], distro: false });
    await upAtBackup(n);
    n.hear("home", 0);
    n.home().refuse["/hello"] = "invalid";       // home up but not serving: the backup stays in use
    await settle();
    delete n.home().refuse["/hello"];
    n.queue("home", { channel: "aa", posts: ["at the old home"] });
    const from = n.at("home").length;
    assert.equal(await n.self._forgetAtNode("the user chose another RFed node"), true);
    assert.deepEqual(n.at("home").slice(from), ["link", "/hello [true, nil]", "/channel/pull aa", "/forget", "closed"]);
    assert.deepEqual(n.posts, ["at the old home"]);
});

// ── Settings ────────────────────────────────────────────────────────────────

test("Settings: the backup's switch, Automatic backup node and the node; with automatic off a field that is no node's hash, or is the RFed node, is refused and nothing is saved; a change is kept after the node given up is told", async () => {
    const make = async (fields) => {
        const n = await network({ names: ["home", "b"], distro: false, channels: [] });
        const elements = {
            "cfg-backup-on": { checked: fields.on },
            "cfg-backup-auto": { checked: fields.automatic ?? false },
            "cfg-backup-node": { value: fields.node },
            "cfg-backup-refusal": { textContent: "" },
        };
        const calls = [];
        const RnsClient = {
            _cfg: n.self._cfg,
            _forgetAtNode: async () => { calls.push("forget home"); return true; },
            _backupSettingsChanged: async (change) => { calls.push(["backup", change]); },
            reconnect: async (why) => { calls.push(why); },
        };
        const app = { state: { showSettings: true }, render() {} };
        const save = install(app, {
            document: { getElementById: (id) => elements[id] ?? null },
            RnsClient, PagePolicy: {}, OwnNames: {}, sSet: n.storage.sSet, DEFAULT_CONFIG: { rfedNodeHash: n.home().hash },
            backupFieldRefusal, nodeHash, console: { warn() {}, error() {}, log() {} },
        }, ["async _saveSettings()"]);
        return { n, elements, calls, save: () => save._saveSettings() };
    };
    for (const [node, why] of [["bb".repeat(15), /32 hexadecimal characters/], [null, /another node than your RFed node/]]) {
        const s = await make({ on: true, node: node ?? "HOME" });
        if (node === null) s.elements["cfg-backup-node"].value = s.n.home().hash.toUpperCase();
        await s.save();
        assert.match(s.elements["cfg-backup-refusal"].textContent, why, "the reason shows under the field");
        assert.deepEqual(s.calls, [], "nothing saved, no node told, no reconnect");
    }
    const s = await make({ on: false, node: ` ${"cc".repeat(16).toUpperCase()} ` });
    await s.save();
    assert.deepEqual(s.calls, [["backup", { home: s.n.home().hash, on: false, automatic: false, chosen: "cc".repeat(16) }], "reconnect() for the saved settings"],
        "the backup's change goes first (its node given up is told), then the reconnect");
    const automatic = await make({ on: true, automatic: true, node: "not a node" });
    await automatic.save();
    assert.deepEqual(automatic.calls[0], ["backup", { home: automatic.n.home().hash, on: true, automatic: true, chosen: null }],
        "automatic: the field, not shown, is not looked at");
});

test("Settings shows the switch, Automatic backup node with the node named, the field with it off, and while the backup is in use, which node serves the device", async () => {
    const modal = methodBody("_renderSettingsModal()");
    assert.match(modal, /h\("span", \{ className: "row-label" \}, "Backup node"\)/);
    assert.match(modal, /h\("input", \{ id: "cfg-backup-on", type: "checkbox", checked: backup\.on \}\)/, "on by default (BackupState)");
    assert.match(modal, /h\("span", \{ className: "row-label" \}, "Automatic backup node"\)/);
    assert.match(modal, /h\("input", \{ id: "cfg-backup-auto", type: "checkbox", checked: backup\.automatic,/, "on by default (BackupState)");
    assert.match(modal, /h\("div", \{ className: "field-hint", id: "cfg-backup-named", hidden: !backup\.automatic \}/, "the node named, while automatic");
    assert.match(modal, /h\("div", \{ className: "settings-field", id: "cfg-backup-node-field", hidden: backup\.automatic \}/, "the field, with automatic off");
    assert.match(modal, /h\("label", \{ htmlFor: "cfg-backup-node" \}, "Backup RFed node"\)/);
    assert.match(modal, /backup\.using\s*\? h\("div", \{ className: "field-hint", id: "cfg-backup-in-use" \}/, "a line while the backup is in use");
    const n = await network({ names: ["home", "b"] });
    assert.deepEqual(n.self.backupState(), { on: true, automatic: true, chosen: null, auto: null, node: null, using: null });
    n.self._backup.setAuto(n.node("b").hash);
    n.self._rfedUsing = n.node("b").hash;
    assert.deepEqual(n.self.backupState(), { on: true, automatic: true, chosen: null, auto: n.node("b").hash, node: n.node("b").hash, using: n.node("b").hash });
});

test("a start keeps the backup in use while it is activated, and only when it is still this device's backup", async () => {
    const n = await network({ names: ["home", "b", "c"] });
    assert.equal(n.self._backupInUseAtStart(), null, "nothing activated: home");
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.self._backup.setActivated(n.node("b").hash);
    assert.equal(n.self._backupInUseAtStart(), n.node("b").hash);
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("c").hash);
    assert.equal(n.self._backupInUseAtStart(), null, "activated at a node that is no longer the backup: home");
    n.self._backup.setAutomatic(false);
    n.self._backup.setChosen(n.node("b").hash);
    n.self._backup.setOn(false);
    assert.equal(n.self._backupInUseAtStart(), null, "backup off: home");
});

test("a start: LXMF goes to the lxmf.propagation of the node in use, and a key kept for another propagation node is let go", async () => {
    const home = await Identity.create();
    const backup = await Identity.create();
    const quiet = { log() {}, warn() {}, error() {} };
    const run = async ({ using, keptKey }) => {
        const STOP = new Error("the endpoint is being built (the test stops here)");
        // No stopped session left a send on its way here (LXMF_BEHAVIOUR.md §11.1).
        const self = { _setStatus() {}, _backupInUseAtStart: () => using, _decideStoppedSends() {} };
        install(self, {}, ["_rfedNodeInUse()"]);
        const env = {
            IdMgr: { has: true, id: null }, ActiveTab: { held: true }, console: quiet, Rfed, addressHexOf, fromHex,
            loadConfig: async () => ({ rfedNodeHash: home.hashHex, lxmfPropagationOverride: "", propagationNodePubKey: keptKey,
                exchangeUrl: "https://node.example/reticulum", interfaceName: "Retichat Web" }),
            ContactStore: { resetPropagationTimers() {} }, rnsLog() {},
            // The page's localStorage, which connect() clears of old builds' exchange sessions.
            localStorage: Object.defineProperty({}, "removeItem", { value(key) { delete this[key]; } }),
            Endpoint: class { constructor() { throw STOP; } },
        };
        await compile("async connect()", env)(self)().catch((e) => { if (e !== STOP) throw e; });
        return self;
    };
    const homeKey = toHex(home.publicKey);
    const atHome = await run({ using: null, keptKey: homeKey });
    assert.equal(atHome._rfedUsing, null);
    assert.equal(atHome._cfg.propagationNodeHash, Rfed.propagationAddress(home.hashHex));
    assert.equal(atHome._cfg.propagationNodePubKey, homeKey, "the key kept is this node's");
    const atBackup = await run({ using: backup.hashHex, keptKey: homeKey });
    assert.equal(atBackup._rfedUsing, backup.hashHex, "the backup activated: the node in use from the start");
    assert.equal(atBackup._cfg.propagationNodeHash, Rfed.propagationAddress(backup.hashHex), "LXMF at the backup's lxmf.propagation (the plan's §7)");
    assert.equal(atBackup._cfg.propagationNodePubKey, "", "home's key would build a link to home: the backup's announce brings its own");
});
