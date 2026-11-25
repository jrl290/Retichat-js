// Backup, RFed-spec-next RFed.md §7: what lib/rfed_backup.js keeps and
// decides for the web client (app-links APPS-NEW-PROTOCOL-PLAN.md §7, "How
// each client does it (stage 7)"): the backup's settings and state across
// restarts, the automatic choice of a backup node (the nearest other node
// heard whose announce says backup, never home, kept), `since` for the hello
// that activates the backup, when the backup is to be brought in step, one
// in-step run at a time, what a failed attempt at home means, and what the
// Settings field takes. rfed_backup_app.test.mjs runs app.js over them.

import assert from "node:assert/strict";
import test from "node:test";

import {
    BackupState, NodesHeard, OneRunAtATime, IN_STEP_AGAIN_MS, KEY,
    backupFieldRefusal, homeIsDown, nodeHash,
} from "./lib/rfed_backup.js";
import { memoryStorage } from "./test_app_source.mjs";

const HOME = "aa".repeat(16);
const B = "bb".repeat(16);
const C = "cc".repeat(16);
const D = "dd".repeat(16);
const HOUR = 3600 * 1000;

function state(now = 1_800_000_000_000) {
    const storage = memoryStorage();
    const clock = { now };
    const backup = new BackupState({ get: storage.sGet, set: storage.sSet, now: () => clock.now });
    return { backup, storage, clock };
}

const usable = (name, backup = true) => ({ announce: { name, cost: null, version: 3, backup }, usable: true });

// ── The settings and what is kept ──────────────────────────────────────────

test("backup is on by default, and a switch the user turns off stays off across restarts", () => {
    const { backup, storage } = state();
    assert.equal(backup.on, true, "on by default at both ends (RFed.md §7)");
    backup.setOn(false);
    assert.equal(storage.sGet(KEY.ON), false);
    const again = new BackupState({ get: storage.sGet, set: storage.sSet });
    assert.equal(again.on, false, "kept across restarts");
    again.setOn(true);
    assert.equal(again.on, true);
});

test("the backup node is the user's choice, else the automatic one; never the home node; none while backup is off", () => {
    const { backup } = state();
    assert.equal(backup.node(HOME), null, "nothing chosen yet");
    backup.setAuto(B);
    assert.equal(backup.node(HOME), B, "the automatic choice");
    backup.setChosen(C.toUpperCase());
    assert.equal(backup.chosen, C, "a node's identity hash, kept lowercase");
    assert.equal(backup.node(HOME), C, "the user's choice comes first");
    assert.equal(backup.node(C), null, "never the home node");
    backup.setChosen(null);
    assert.equal(backup.node(HOME), B, "empty: the automatic one again");
    backup.setOn(false);
    assert.equal(backup.node(HOME), null, "none while backup is off");
    assert.equal(backup.auto, B, "the automatic choice is kept until the user changes it or the node answers no_backup");
    backup.setChosen("not a node");
    assert.equal(backup.chosen, null);
});

test("the activation, and when this device last heard from home, are kept across restarts", () => {
    const { backup, storage } = state();
    backup.setActivated(B);
    backup.heardHome(HOME, 1_000);
    const again = new BackupState({ get: storage.sGet, set: storage.sSet });
    assert.equal(again.activated, B);
    assert.equal(again.homeHeardAt(HOME), 1_000);
    assert.equal(again.homeHeardAt(C), null, "heard from another home node is not this one's");
    again.setActivated(null);
    assert.equal(again.activated, null, "silent");
});

test("since: the whole seconds since home was last heard, rounded up so nothing after that answer is left out; nil when home was never heard", () => {
    const { backup, clock } = state();
    assert.equal(backup.since(HOME), null, "never heard: nil, which queues nothing (RFed.md §7.2)");
    backup.heardHome(HOME, clock.now - 90_500);
    assert.equal(backup.since(HOME), 91, "90.5 s ago: 91, so an item that arrived just after the last answer is in");
    assert.equal(backup.since(HOME, clock.now - 90_500), 0, "at the very time it was heard: 0");
    assert.equal(backup.since(HOME, clock.now - 200_000), 0, "never negative (a clock set back)");
    assert.equal(backup.since(C), null, "counted from this home only");
    backup.heardHome(HOME, 0);
    assert.equal(backup.since(HOME, 2 ** 40 * 1000), 0xffffffff, "at most a uint32, as the hello packs it");
});

test("in step: due when nothing was brought, when the lists differ (as sets), or when that hello is a day old; not otherwise", () => {
    const { backup, clock } = state();
    const own = { channels: [[C, false], [D, false]], distros: [B], relays: [] };
    assert.equal(backup.inStepDue(B, own), "nothing was brought to it yet");
    backup.setBrought(B, own, clock.now);
    assert.equal(backup.inStepDue(B, own), null, "in step");
    assert.equal(backup.inStepDue(B, { channels: [[D, false], [C.toUpperCase(), false]], distros: [B], relays: [] }), null,
        "the order a store keeps, and the case of hex, say nothing");
    assert.match(backup.inStepDue(B, { channels: [[C, false]], distros: [B], relays: [] }), /differ/, "a channel left");
    assert.match(backup.inStepDue(B, { channels: [[C, false], [D, true]], distros: [B], relays: [] }), /differ/, "a wake flag changed");
    assert.match(backup.inStepDue(B, { channels: [[C, false], [D, false]], distros: [], relays: [] }), /differ/, "the Distro removed");
    assert.match(backup.inStepDue(B, { ...own, relays: [[C, null]] }), /differ/, "a relay added");
    assert.equal(backup.inStepDue(C, own), "nothing was brought to it yet", "what was brought to another node is not this one's");
    clock.now += IN_STEP_AGAIN_MS - 1;
    assert.equal(backup.inStepDue(B, own), null, "less than a day");
    clock.now += 1;
    assert.match(backup.inStepDue(B, own), /a day old or more/, "a day: brought in step again, which renews what is registered there (§10)");
    assert.equal(IN_STEP_AGAIN_MS, 24 * HOUR);
});

test("the backup's key and the Distro's announce there are kept for that node only", () => {
    const { backup, clock } = state();
    backup.setPublicKey(B, "5b".repeat(64));
    assert.equal(backup.publicKey(B), "5b".repeat(64));
    assert.equal(backup.publicKey(C), null);
    backup.setPublicKey(C, "short");
    assert.equal(backup.publicKey(C), null, "a key is 64 bytes");
    assert.equal(backup.distroAnnounceDue(B, D, "aa", HOUR), "this device has handed none in at this node");
    backup.setDistroAnnounced(B, D, "aa");
    assert.equal(backup.distroAnnounceDue(B, D, "aa", HOUR), null);
    assert.equal(backup.distroAnnounceDue(B, D, "ab", HOUR), "what it says has changed");
    assert.equal(backup.distroAnnounceDue(C, D, "aa", HOUR), "this device has handed none in at this node");
    clock.now += HOUR;
    assert.match(backup.distroAnnounceDue(B, D, "aa", HOUR), /a day or more/);
});

// ── The automatic choice ───────────────────────────────────────────────────

test("the automatic choice: the nodes heard whose announce says version 3 and backup, never home, the fewest hops, then the first heard", () => {
    const heard = new NodesHeard();
    assert.equal(heard.choose(HOME), null, "none heard: none (the first such announce makes it)");
    heard.hear(HOME, { ...usable("home"), hops: 0 });
    assert.equal(heard.choose(HOME), null, "never the home node, however near");
    heard.hear(B, { ...usable("b"), hops: 3 });
    heard.hear(C, { ...usable("c"), hops: 2 });
    heard.hear(D, { ...usable("d", false), hops: 1 });
    heard.hear("ee".repeat(16), { announce: { name: "old", cost: null, version: 2, backup: false }, usable: false, hops: 1 });
    assert.equal(heard.choose(HOME).node, C, "the fewest hops among those that take backups");
    heard.hear("11".repeat(16), { ...usable("same hops, heard later"), hops: 2 });
    assert.equal(heard.choose(HOME).node, C, "at the same hops, the first heard");
    heard.hear("22".repeat(16), { ...usable("no path held"), hops: null });
    assert.equal(heard.choose(HOME).node, C, "a node whose hops are not known counts after every node whose are");
    assert.equal(heard.choose(HOME, [C]).node, "11".repeat(16), "one refused no_backup in this connection is left out");
    heard.hear(C, { ...usable("c", false), hops: 2 });
    assert.equal(heard.choose(HOME).node, "11".repeat(16), "a node whose announce now says no backup is left out");
    assert.equal(heard.get(C).first, 2, "heard again, it keeps its place in the order (third heard)");
    heard.clear();
    assert.equal(heard.choose(HOME), null, "a new connection hears again");
});

test("a node heard keeps its key and the announce it last gave, for a link to it", () => {
    const heard = new NodesHeard();
    const event = { announce: {} };
    heard.hear(B, { ...usable("b"), hops: 1, key: "5b".repeat(64), event });
    heard.hear(B, { ...usable("b again"), hops: 4 });
    assert.equal(heard.get(B).key, "5b".repeat(64), "kept when an announce gives none");
    assert.equal(heard.get(B).event, event);
    assert.equal(heard.get(B).hops, 4, "the latest hop count");
    assert.equal(heard.get(B).name, "b again");
});

// ── One run at a time ──────────────────────────────────────────────────────

test("one in-step run at a time: asks during a run are one more run after it, never two at once", async () => {
    const started = [];
    const gates = [];
    const runs = new OneRunAtATime((why) => {
        started.push(why);
        return new Promise((resolve) => gates.push(resolve));
    }, { log: { error: () => assert.fail("no run fails") } });
    const first = runs.ask("a hello at home");
    assert.equal(runs.busy, true);
    const second = runs.ask("a channel joined");
    const third = runs.ask("the Distro changed");
    assert.equal(second, third, "the asks made during a run are covered by one more run");
    assert.deepEqual(started, ["a hello at home"], "one at a time");
    gates.shift()();
    await first;
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(started, ["a hello at home", "a channel joined"], "one more after it, for the first ask that came during it");
    gates.shift()();
    await second;
    assert.equal(runs.busy, false);
    assert.deepEqual(started.length, 2, "and no other");
});

test("a run that fails is said, and nothing runs again on its account", async () => {
    const said = [];
    let n = 0;
    const runs = new OneRunAtATime(async () => { n++; throw new Error("the link closed"); }, { log: { error: (line) => said.push(line) }, what: "Bringing the backup in step" });
    await runs.ask("a hello at home");
    assert.equal(n, 1);
    assert.deepEqual(said, ["[retichat] Bringing the backup in step failed: the link closed"]);
    assert.equal(runs.busy, false);
});

// ── Home down, as the app sees it ──────────────────────────────────────────

test("home is down when its link never came up or closed before its hello was answered; an answer, or this device's own exchange, is not", () => {
    assert.equal(homeIsDown({}), true, "never came up, or no answer to the hello");
    assert.equal(homeIsDown({ answered: true }), false, "a refused hello at home is an answer, not a home that is down (the plan's §7)");
    assert.equal(homeIsDown({ lostByExchange: true }), false, "the exchange lost the link request: this device's connection, not home");
    assert.equal(homeIsDown({ exchangeDown: true }), false, "the exchange is down: its return re-drives the link");
});

// ── The Settings field ─────────────────────────────────────────────────────

test("the Backup RFed node field: empty is automatic; a node's identity hash otherwise, and not the RFed node", () => {
    assert.equal(backupFieldRefusal("", HOME), null, "empty: chosen automatically");
    assert.equal(backupFieldRefusal("  ", HOME), null);
    assert.equal(backupFieldRefusal(B, HOME), null);
    assert.equal(backupFieldRefusal(B.toUpperCase(), HOME), null, "hex in any case");
    assert.match(backupFieldRefusal("bb".repeat(15), HOME), /32 hexadecimal characters/);
    assert.match(backupFieldRefusal("zz".repeat(16), HOME), /32 hexadecimal characters/);
    assert.match(backupFieldRefusal(HOME, HOME.toUpperCase()), /another node than your RFed node/, "never the home node");
    assert.equal(nodeHash(` ${B.toUpperCase()} `), B);
    assert.equal(nodeHash(42), null);
});

test("lib/rfed_backup.js touches neither the network nor lib/rns, and nothing at load", async () => {
    const { readFile } = await import("node:fs/promises");
    const source = await readFile(new URL("./lib/rfed_backup.js", import.meta.url), "utf8");
    const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    assert.doesNotMatch(code, /^import /m, "it imports nothing: no lib/rns call at load, in a browser or under Node (stage 6's boot fault)");
    assert.doesNotMatch(code, /\b(?:localStorage|fetch|setTimeout|setInterval|Buffer)\b/, "no storage, network, clock or Buffer of its own: they are given");
});
