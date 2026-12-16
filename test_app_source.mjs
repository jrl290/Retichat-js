/**
 * Test support (not a test, not deployed): run shipped code from app.js under
 * Node. app.js cannot be imported here (its module graph needs the browser's
 * importmap), so a method, an object literal or a function is cut out of the
 * source and compiled over the names a test binds — as privacy_filter.test.mjs
 * and display_names_wiring.test.mjs do. `this.` reads as `self.`.
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Buffer } from "node:buffer";
import { afterEach, after } from "node:test";
import { setTimeout as setRealTimeout, clearTimeout as clearRealTimeout } from "node:timers";
import { Emitter } from "./lib/reticulum/emitter.js";
import { Endpoint } from "./lib/reticulum/endpoint.js";
import { LxmfClient } from "./lib/lxmf/client.js";
import { PostInterface } from "./lib/post/post_interface.js";
import { addInOrder } from "./lib/message_order.js";
import { statusChangeVerdict, packedMessage, packedHeld } from "./lib/group_status.js";
import { GROUP_ENTRIES_IN_RETICHAT_FIELD } from "./lib/retichat_field.js";
import { groupSyncFields, groupSyncDisposition, inviteMembers } from "./lib/group_sync.js";
import { groupSyncEntryId } from "./lib/distro_outbox.js";
import { receivedRecord } from "./lib/retichat_message.js";
import { distroTransferKeyFromFields } from "./lib/message_fields.js";
import { sentTimeMs } from "./lib/day_markers.js";
import { concat, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { readMessage, PayloadRefused, validityOf, Validity, Field, distroAppData } from "./lib/lxmf/index.js";
import { Identity, announceStampMaterial, stampExtension, isWorth, ANNOUNCE_STAMP_COST } from "./lib/reticulum/index.js";
import { addressHexOf, sha256 } from "./lib/hashes.js";

export const app = await readFile(new URL("./app.js", import.meta.url), "utf8");

function braceMatch(from, label) {
    const open = app.indexOf("{", from);
    let depth = 0;
    for (let i = open; i < app.length; i++) {
        if (app[i] === "{") depth++;
        else if (app[i] === "}" && --depth === 0) return [open, i];
    }
    throw new Error(`could not brace-match ${label}`);
}

/** The body of the method with this exact signature (4-space indent), its
 *  brace looked for after the whole signature, which may hold braces of its
 *  own (a destructured `{ at = null, … } = {}`). */
export function methodBody(signature) {
    const start = app.indexOf(`\n    ${signature} {`);
    assert.notEqual(start, -1, `${signature} is missing from app.js`);
    const [open, close] = braceMatch(start + `\n    ${signature}`.length, signature);
    return app.slice(open + 1, close);
}

/** The source of `const name = { ... }`. */
export function objectLiteral(name) {
    const start = app.indexOf(`\nconst ${name} = {`);
    assert.notEqual(start, -1, `${name} is missing from app.js`);
    const [open, close] = braceMatch(start, name);
    return app.slice(open, close + 1);
}

function functionBody(name) {
    const start = app.indexOf(`\nfunction ${name}(`);
    assert.notEqual(start, -1, `function ${name} is missing from app.js`);
    const [open, close] = braceMatch(app.indexOf(")", start), name);
    return app.slice(open + 1, close);
}

const params = (signature) => signature.slice(signature.indexOf("(") + 1, signature.lastIndexOf(")"))
    .split(",").map((p) => p.trim()).filter(Boolean);

/** A method compiled over `env`; call the result with `self` to bind it. */
export function compile(signature, env) {
    const body = methodBody(signature).replaceAll("this.", "self.");
    const names = Object.keys(env);
    const f = new Function(...names, "self", ...params(signature),
        signature.startsWith("async ") ? `return (async () => {${body}})();` : body);
    return (self) => (...args) => f(...names.map((n) => env[n]), self, ...args);
}

export const methodName = (signature) => signature.replace(/^async /, "").split("(")[0];

/** RnsClient's count of its work for the status dot's pulse (busy,
 *  busyWith), which the methods that sync and pull call on `this`. */
const BUSY_METHODS = ["busy(reason, on)", "async busyWith(reason, work)"];

/** Compile `signatures` onto `self` over `env`. When one of them counts its
 *  work (this.busy, this.busyWith) and `self` has no count of its own, the
 *  shipped one is compiled onto it too, with no listeners. */
export function install(self, env, signatures) {
    for (const signature of signatures) self[methodName(signature)] = compile(signature, env)(self);
    if (!("busy" in self) && signatures.some((signature) => /this\.busy(With)?\(/.test(methodBody(signature)))) {
        self._busy ??= new Map();
        self._onBusy ??= [];
        for (const signature of BUSY_METHODS) self[methodName(signature)] = compile(signature, {})(self);
    }
    return self;
}

/** What the message stores (MsgStore, GroupMsgStore, ChannelMsgStore)
 *  import from lib/ for their order (lib/message_order.js), bound under
 *  every build unless `env` names it, so a store built here keeps the
 *  shipped conversation order. */
const STORE_IMPORTS = { addInOrder };

/** An object literal (MsgStore, Harness, …) built over `env`. */
export function build(name, env) {
    env = { ...STORE_IMPORTS, ...env };
    const names = Object.keys(env);
    return new Function(...names, `return ${objectLiteral(name)};`)(...names.map((n) => env[n]));
}

/** A top-level function built over `env`. */
export function fn(name, args, env) {
    const names = Object.keys(env);
    return new Function(...names, `return function(${args}) {${functionBody(name)}};`)(...names.map((n) => env[n]));
}

/** The value of a top-level `const NAME = <expression>;` (one statement). */
export function constValue(name, env = {}) {
    const start = app.indexOf(`\nconst ${name} = `);
    assert.notEqual(start, -1, `const ${name} is missing from app.js`);
    const from = start + `\nconst ${name} = `.length;
    const end = app.indexOf(";\n", from);
    const names = Object.keys(env);
    return new Function(...names, `return (${app.slice(from, end)});`)(...names.map((n) => env[n]));
}

/**
 * What connect() does with each `message` event of lib/lxmf's client: the
 * app's record of it (_recordOf, lib/retichat_message.js receivedRecord),
 * then _takeLxmfMessage(record), both compiled over `env` (which gives
 * ContactStore, MsgStore, RnsClient, console, …; receivedRecord,
 * distroTransferKeyFromFields, sentTimeMs, Buffer and lib/lxmf's Field are
 * bound unless `env` names them). Call the result with `self`; the handler takes the event
 * (`{ message, validity, method, transientId }`, `message` a lib/lxmf
 * Message) and resolves to the record once the message is taken.
 */
export function messageHandler(env) {
    env = { receivedRecord, distroTransferKeyFromFields, sentTimeMs, Buffer, Field, ...env };
    const recordOf = compile("_recordOf(event)", env);
    const take = compile("_takeLxmfMessage(lxmfMsg)", env);
    return (self) => async (event) => {
        const record = await recordOf(self)(event);
        take(self)(record);
        return record;
    };
}

/**
 * What RnsClient holds of the backup (RFed.md §7; app.js "Backup") in a page
 * that has none in use: home is the node in use (as _rfedNodeInUse reads it
 * with no backup in use), no link of its own is open, no node has been
 * heard, the held link's opening says [true, nil] and means nothing for a
 * backup, nothing runs before or after a hello's run, and home is not
 * asked for a backup node. Spread into the stub of a test of the held
 * link's methods that has no backup.
 */
export function withoutBackup() {
    return {
        async _askHomeForBackup() {},
        _rfedUsing: null,
        _rfedOpenings: new WeakMap(),
        _rfedVisits: new Set(),
        _backupRefused: new Set(),
        _nodesHeard: { get: () => null, clear() {} },
        _rfedNodeInUse() { return this._cfg?.rfedNodeHash ?? ""; },
        _rfedOpening() { return { accepted() {}, failed() {} }; },
        async _backupBeforeRun() {},
        _backupInStep() {},
    };
}

/** localStorage as sGet/sSet see it. `watch` is until()'s event for what
 *  the stores built over it keep: each write, once it is made. */
export function memoryStorage() {
    const data = new Map();
    const writes = events();
    return {
        data,
        sGet: (k) => (data.has(k) ? JSON.parse(data.get(k)) : null),
        sSet: (k, v) => { const kept = data.set(k, JSON.stringify(v)); writes.notify(); return kept; },
        watch: writes.watch,
    };
}

/**
 * Two identities of Reticulum-post's js/vectors, with a network stamp of
 * their lxmf.delivery, worth 25 over `material`, so that a test needs no
 * search for one. Bob, its device: the stamp is announce_stamp's in
 * stamp_vectors.json. Alice, its Distro: lib/reticulum made the stamp.
 */
export const BOB = {
    privateKey: "c8d3753ff875808a925eeeaa3102449191da02ef1968fb34a4272a8196b39c508f8c61ebb4678bc5a7dafce180ab1294c881c4890de2fa2f6879ecba2228ba18",
    hash: "cf8a829939a16f3238324b100cf556e9",
    material: "cf8a829939a16f3238324b100cf556e9486b43c4f826cae45002a1c7f810831b81723b7494f652073f327e399c95b4150fe5145158afc16ae13d36c2c2e5ff802efedbedab239a46c129dfd0ce3065266ec60bc318e2c0f0d908",
    stamp: "430c458d7e9a0000000000271e09",
};
export const ALICE = {
    privateKey: "e0fe106f8deac5608bf97017e04e9b24641b1f7bb3515495d871f1745a2a1640452e0b9d41d7429de23e86ff682a49396e706100deca4e423c2b76a87a654509",
    hash: "7f2de20408b715707b7955dc545bd48b",
    material: "7f2de20408b715707b7955dc545bd48b889cd6800ffb94aae42359addc52c3bfb8e27f6d9f7aeefb9ed639cf834299558fdcef8c1fc2631726cb4f60b2618aaa676ce36bfb2ef2363416bc123e01b5386ec60bc318e2c0f0d908",
    stamp: "022a96df82b7d1245ff3a1da3329",
};

/** The stamp of one of them as app.js keeps it (_keptStamp). */
export const keptStampOf = ({ hash, stamp }) => ({ destination: hash, stamp });

/**
 * What the Distro's announce says, its network stamp with it
 * (LXMF_BEHAVIOUR.md §4.1). A test that runs _publishDistroAnnounce, or
 * brings a backup in step, installs these beside it, over stampEnv().
 */
export const DISTRO_APP_DATA_METHODS = ["_distroAppData()", "_distroToStamp()", "_keptStamp(key, dest)"];

/** What DISTRO_APP_DATA_METHODS and the search for a stamp import, and the keys the stamps are kept under. */
export function stampEnv() {
    return {
        distroAppData, announceStampMaterial, stampExtension, isWorth, ANNOUNCE_STAMP_COST, fromHex, toHex,
        OWN_STAMP: constValue("OWN_STAMP"), DISTRO_STAMP: constValue("DISTRO_STAMP"),
    };
}

/**
 * The methods an accept or a leave goes through once the group handler has
 * taken it (RFed-spec Group.md, "Member statuses and keys"): the decision by
 * signature, the count (and the creator's copy), the hold, and the elements
 * of a `status`. A test that runs the real _handleGroupMessage over accepts
 * and leaves installs these beside it, over groupStatusEnv().
 */
export const GROUP_STATUS_METHODS = [
    "_applyGroupStatusChange(groupId, src, action, event = null, packed = null)",
    "_takeGroupStatusChange(lxmfMsg, groupId, src, action, event = null)",
    "async _takeGroupStatuses(group, statuses)",
    "async _takeGroupStatusElement(groupId, element, mine)",
    "_holdGroupStatusChange(lxmfMsg, groupId, src, action)",
    "_decideHeldGroupChanges()",
    "async _decideHeldGroupChangesNow()",
];

/** The body of the method with this exact signature (methodBody: its brace
 *  looked for after the whole signature). */
const wholeMethodBody = methodBody;

/** compile, for a method whose parameter defaults read `this.` too
 *  (`identity = this._knownIdentity(…)`): they read `self.`; and whose
 *  signature may hold a brace (`{ fresh = true } = {}`). */
export function compileMethod(signature, env) {
    const body = wholeMethodBody(signature).replaceAll("this.", "self.");
    const list = params(signature).join(", ").replaceAll("this.", "self.");
    const names = Object.keys(env);
    const f = new Function(...names, "self", ...(list ? [list] : []),
        signature.startsWith("async ") ? `return (async () => {${body}})();` : body);
    return (self) => (...args) => f(...names.map((n) => env[n]), self, ...args);
}

/** install, by compileMethod. */
export function installMethods(self, env, signatures) {
    for (const signature of signatures) self[methodName(signature)] = compileMethod(signature, env)(self);
    return self;
}

/**
 * The app's record of a received message and its signature checks, on
 * RnsClient: _recordOf (lib/retichat_message.js receivedRecord), the record
 * of a message read off lib/lxmf's paths (a Distro blob, a `status`'s
 * element), the identity lib/lxmf holds for a source (`self._endpoint`'s
 * known keys) and the one a source is checked under (_identityFor: that,
 * else its contact row's key, so the environment needs ContactStore), the
 * check of a held accept or leave, and how a contact's key reaches the
 * endpoint (_rememberLxmfKey). Install with installMethods over
 * recordEnv().
 */
export const RECORD_METHODS = [
    "_recordOf(event)",
    "async _recordOfRead(message, method)",
    "_knownIdentity(sourceHex)",
    "async _identityFor(sourceHex)",
    "async _checkSigned(dest, src, signature, payload, identity = this._knownIdentity(toHex(src)))",
    "async _rememberLxmfKey(publicKey, endpoint = this._endpoint)",
];

/**
 * Every name app.js imports, bound to what its module exports, as the page
 * has them (`import { a as b }` binds b, `import * as X` the module, a
 * default import its default): an environment that follows app.js's
 * imports, for code compiled over many of them. Asynchronous (it imports
 * the modules); a test spreads it under its own stubs.
 */
export async function appImports() {
    const names = {};
    for (const { spec, star, byDefault, named } of importClauses()) {
        const mod = await import(spec === "buffer" ? "node:buffer" : new URL(spec, new URL("./app.js", import.meta.url)).href);
        if (star) { names[star] = mod; continue; }
        if (byDefault) names[byDefault] = mod.default;
        for (const [from, as] of named) names[as] = mod[from];
    }
    return names;
}

/** app.js's import statements: each one's module, and the names it binds
 *  (`star` for `import * as X`, `byDefault`, `named` as [export, local]). */
function importClauses() {
    const head = app.slice(0, app.search(/\n(?:const|let|var|function|class) /));
    return [...head.matchAll(/^import\s+([\s\S]*?)\s+from\s+["']([^"']+)["'];/gm)].map(([, clause, spec]) => {
        const star = clause.trim().match(/^\*\s+as\s+([\w$]+)$/)?.[1] ?? null;
        const list = clause.match(/\{([\s\S]*)\}/);
        const byDefault = star ? null : clause.replace(/\{[\s\S]*\}/, "").replace(/,/g, "").trim() || null;
        const named = star || !list ? [] : list[1].split(",").map((p) => p.trim()).filter(Boolean).map((part) => {
            const [from, as = from] = part.split(/\s+as\s+/).map((p) => p.trim());
            return [from, as];
        });
        return { spec, star, byDefault, named };
    });
}

/** Every name app.js binds at its top level: what it imports, and what it
 *  declares (const, let, function, class). A method cut out of it reads
 *  these, and nothing else of its module. */
export function appTopLevelNames() {
    const names = new Set();
    for (const { star, byDefault, named } of importClauses()) {
        if (star) names.add(star);
        if (byDefault) names.add(byDefault);
        for (const [, as] of named) names.add(as);
    }
    for (const [, name] of app.matchAll(/^(?:const|let|var|(?:async\s+)?function\*?|class)\s+([A-Za-z_$][\w$]*)/gm)) names.add(name);
    return [...names];
}

/** What RECORD_METHODS import from lib/; `PeerRatchets` and `ContactStore`
 *  are the page's (none kept, and no contact row, unless given: a test with
 *  its own ContactStore spreads it after). */
export function recordEnv({ PeerRatchets = { load: () => null }, ContactStore = { get: () => null } } = {}) {
    return { receivedRecord, validityOf, Validity, Identity, toHex, fromHex, concat, sha256, addressHexOf, PeerRatchets, ContactStore, console };
}

/**
 * Who the user is in a group, and as whom it sends there
 * (GROUPS-DISTRO-DESIGN.md §8.1, §8.7, §9.1): the self set of a member list,
 * a held group's, the group signer and the §8.7 refusal, over the sending
 * identity they resolve through. A test that runs group code installs these
 * beside it, over groupSelfEnv().
 */
export const GROUP_SELF_METHODS = [
    "sendingIdentity()",
    "_signerFor(srcHash)",
    "_selfOf(members, ownMember)",
    "_groupSelf(group)",
    "_groupSigner(group)",
    "_inviteOwnMember(listed)",
    "groupFormerDistroText(group)",
    "_distroSelf()",
    "_isKnownSibling(group, hash)",
];

/**
 * The distro path's group branch (GROUPS-DISTRO-DESIGN.md §6.1-6.5): the
 * group message reaching D, its hold and the replay and forgetting of what
 * is held. A test that runs _handleDistroBlob over group traffic installs
 * these beside it and beside _handleGroupMessage.
 */
export const GROUP_DISTRO_METHODS = [
    "_holdGroupArrival(lxmfMsg, groupInfo, srcHash, group, arrival)",
    "_replayHeldGroupArrivals(groupId)",
    "_forgetHeldGroupArrivals(groupId, why)",
    "_handleDistroGroupMessage(data, record, srcHex, entries)",
];

/**
 * The group sync G (GROUPS-DISTRO-DESIGN.md §10, §11; RFed SPEC §17.14): the
 * user's action owed to the distro as a G, and a G received, its rules, the
 * apply table and `left`, the known siblings and what giving D up forgets.
 * Installed beside GROUP_DISTRO_METHODS over groupSyncEnv() and what the
 * send and receive paths read.
 */
export const GROUP_SYNC_METHODS = [
    "_syncGroupAction(op, groupId, extra = null)",
    "_sendDistroGroupSync(op, group, extra = null)",
    "_groupSyncKeys(listed, distroHash, deviceHash)",
    "_handleDistroGroupSync(read, facts)",
    "_applyGroupSync(sync, group, facts)",
    "_joinedFromSync(group, sync, how)",
    "_closeGroupFromSync(id, group, why)",
    "_applyGroupSyncLeft(sync)",
    "_learnDistroSibling(d, by, what)",
    "_onDistroChangedForGroups()",
];

/**
 * A Group envelope's way out, as _dispatchGroupMessage and the group control
 * messages take it: the fan-out to the members, one member's envelope (the
 * time and name state it had given back, when a post goes again or carries
 * on: LXMF_BEHAVIOUR.md §11.1) and its delivery, direct and then the
 * propagated copy, each saying when it is handed to the network (`onGoing`).
 * Installed with installMethods (its signatures hold braces).
 */
export const GROUP_SEND_METHODS = [
    "async _fanoutGroupEnvelope(targets, content, fields, signer = null, onSubmitted = null, perMember = null)",
    "async _sendGroupEnvelope(memberHash, content, fields, signer = null, onSubmitted = null, { at = null, name = null, onPacked = null, onGoing = null } = {})",
    "_deliverGroupEnvelope(memberHash, message, onDelivered = null, onGoing = null)",
];

/** What GROUP_SYNC_METHODS import from lib/, and REACTION_CONTENT_MAX,
 *  the app's own bound on a synced reaction. */
export function groupSyncEnv() {
    return { groupSyncFields, groupSyncDisposition, inviteMembers, groupSyncEntryId, REACTION_CONTENT_MAX: constValue("REACTION_CONTENT_MAX") };
}

/** What GROUP_SELF_METHODS read from the page: the distro this device holds
 *  (none unless `DistroManager` is given), its known siblings (none unless
 *  `KnownSiblingsStore` is given), the device's identity and hash. */
export function groupSelfEnv({ DistroManager = { has: false, identity: null, lxmfDeliveryHash: null, pubKey: null },
    KnownSiblingsStore = { of: () => [], has: () => false }, IdMgr, own, shortHash = (h) => `${String(h ?? "").slice(0, 8)}…` } = {}) {
    return { DistroManager, KnownSiblingsStore, IdMgr, ownLxmfDestinationHash: () => own, shortHash };
}

/** GROUP_SELF_METHODS compiled onto `self` over groupSelfEnv and
 *  `GroupStore`, leaving any of them `self` already has (a test's own
 *  sendingIdentity, say). `own` is the device's lxmf.delivery hash, `me` its
 *  identity. Returns `self`. */
export function installGroupSelf(self, { GroupStore, own, me = null, DistroManager, KnownSiblingsStore } = {}) {
    const IdMgr = { has: true, id: me, pubKey: me ? toHex(me.publicKey) : null };
    const env = { ...groupSelfEnv({ DistroManager, KnownSiblingsStore, IdMgr, own }), GroupStore };
    return install(self, env, GROUP_SELF_METHODS.filter((signature) => !(methodName(signature) in self)));
}

/** What GROUP_STATUS_METHODS read from the page beside the stores: the
 *  verdict and packing helpers, lib/lxmf's reader of a `status`'s elements,
 *  and the switch (GROUP_ENTRIES_IN_RETICHAT_FIELD, false until around
 *  2026-10-26; `overrides` {GROUP_ENTRIES_IN_RETICHAT_FIELD: true} is the
 *  page after it). */
export function groupStatusEnv(overrides = {}) {
    return { statusChangeVerdict, packedMessage, packedHeld, readMessage, PayloadRefused, GROUP_ENTRIES_IN_RETICHAT_FIELD, ...overrides };
}

// ── Waiting for what the code does ─────────────────────────────────────────

/** The real-time bound on a wait: a failure bound only, never a pass path
 *  (DESIGN_PRINCIPLES §7), and generous, so that only a wait that would
 *  never end reaches it, on any machine and under any load. */
export const WAIT_BOUND_MS = 30_000;

/** An event a stand-in reports (a store's writes, a stub's calls):
 *  `notify()` reports one; `watch(look)` calls `look` at each, and gives
 *  back a function that stops it. until() takes `watch`. */
export function events() {
    const looks = new Set();
    return {
        notify: () => { for (const look of [...looks]) look(); },
        watch: (look) => { looks.add(look); return () => looks.delete(look); },
    };
}

/**
 * Waits for state the code reaches asynchronously, on the code's own events
 * (DESIGN_PRINCIPLES §5: its completion signal, never a sleep, a poll or a
 * count of turns): `check()` is looked at now and at each event of `watch`
 * (one, or a list: memoryStorage's `watch`, each write of the stores built
 * over it; an events() a stand-in reports its calls on), and the wait ends
 * with check()'s value once it holds. A check that throws has not held yet
 * (a record not written yet). A wait that never ends fails once
 * WAIT_BOUND_MS of real time have passed, naming `what` it waited for.
 */
export function until(watch, check, what, ms = WAIT_BOUND_MS) {
    return new Promise((resolve, reject) => {
        const stops = [];
        let ended = false;
        let threw = null;
        const end = (settle, value) => {
            if (ended) return;
            ended = true;
            clearRealTimeout(bound);
            for (const stop of stops) stop();
            settle(value);
        };
        const bound = setRealTimeout(() => end(reject, new assert.AssertionError({
            message: `not within ${ms / 1000} s (real time): ${what}${threw ? ` (its check last threw ${threw})` : ""}`,
        })), ms);
        const look = () => {
            if (ended) return;
            let held;
            try { held = check(); } catch (error) { threw = error; return; }
            if (held) end(resolve, held);
        };
        for (const w of [watch].flat()) stops.push(w(look));
        look();
    });
}

/** `promise`'s own outcome: the code's own promise as the event a test
 *  waits for, with a failure naming `what` once WAIT_BOUND_MS of real time
 *  have passed without one, so that a hang fails instead of hanging. */
export function settles(promise, what, ms = WAIT_BOUND_MS) {
    let bound;
    const hung = new Promise((resolve, reject) => {
        bound = setRealTimeout(() => reject(new assert.AssertionError({ message: `not settled within ${ms / 1000} s (real time): ${what}` })), ms);
    });
    return Promise.race([Promise.resolve(promise).finally(() => clearRealTimeout(bound)), hung]);
}

/** Whether `promise` is still pending once every microtask queued so far,
 *  and every one they queue, has run (one turn of the event loop drains
 *  them). For a check that the code waits on what never comes (a read
 *  never answered) where all else it does runs on microtasks: exact, never
 *  a guess at time. Not a wait for anything that takes time (WebCrypto). */
export async function stillPending(promise) {
    let settled = false;
    promise.then(() => { settled = true; }, () => { settled = true; });
    await new Promise((resolve) => setImmediate(resolve));
    return !settled;
}

// ── Nothing thrown where only a log sees it ────────────────────────────────

const unseen = [];
let keeping = false;

/**
 * Called once at the top of a test file: a listener that throws, or a read
 * of a name app.js binds at its top level by code whose sandbox does not
 * give it that name, fails the test it happened in, saying what and where.
 *
 * Until 2026-12-01 neither failed anything. lib/'s emitters catch what a
 * listener throws and only report it (onListenerError: console.error, or
 * the `log` of an Endpoint, LxmfClient or PostInterface), and app.js's own
 * catches only log what they catch. send_queue.test.mjs's sandbox lacked
 * STAMP_CANCELLED: the propagated copy's "failed" listener threw a
 * ReferenceError, its work was never done, and the test passed. Here each
 * such report is kept as well as made; each top-level name of app.js that
 * is not also one of Node's own globals reads, wherever no sandbox binds
 * it, as the ReferenceError it was, and is kept too (Buffer and
 * localStorage are Node's as well: a sandbox without them gets Node's, and
 * this cannot see it). After each test, anything kept fails it.
 */
export function failOnSilentThrows() {
    if (!keeping) {
        keeping = true;
        for (const kind of [Emitter, Endpoint, LxmfClient, PostInterface]) {
            const report = kind.prototype.onListenerError;
            kind.prototype.onListenerError = function onListenerError(name, error) {
                unseen.push(`a listener for "${name}" of ${this.constructor.name} threw ${error?.stack ?? error}`);
                return report.call(this, name, error);
            };
        }
        for (const name of appTopLevelNames()) {
            if (name in globalThis) continue;
            Object.defineProperty(globalThis, name, {
                configurable: true,
                get() {
                    const error = new ReferenceError(`${name} is not defined`);
                    unseen.push(`${name}, which app.js binds at its top level, was read where its sandbox does not give it: ${error.stack}`);
                    throw error;
                },
                set() {
                    unseen.push(`${name}, which app.js binds at its top level, was written where its sandbox does not give it: ${new Error("written").stack}`);
                },
            });
        }
    }
    const check = () => {
        if (!unseen.length) return;
        const found = unseen.splice(0);
        assert.fail(`${found.length === 1 ? "this was" : `these ${found.length} were`} thrown where only a log could see it:\n\n${found.join("\n\n")}`);
    };
    afterEach(check);
    after(check);
}

/** What failOnSilentThrows has kept and no test has failed on yet, taken
 *  (sandbox_guard.test.mjs checks that it keeps what it should). */
export function takeSilentThrows() {
    return unseen.splice(0);
}
