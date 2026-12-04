/**
 * REGRESSION GUARD — the browser signs its registration (Stage 1).
 *
 * Reticulum-post REGISTRATION-STAGE1.md (revision 3, 2026-10-14), §14's
 * post_interface_signed.test.mjs. Until Stage 1 PostInterface registered
 * unsigned, with only its identity hash, and read the session token in plain
 * text from the answer: anyone who knew a hash could take over its
 * registration. Now it asks a challenge (§3), signs its registration with
 * its identity key (§4), decrypts the token the PHP node encrypted to that
 * key (§5), and acts on the answers of §7, §8 and §10: one more round after
 * 409 stale_challenge, a 401 registers again at once, and the answers after
 * which nothing can succeed stop it, saying why ("stopped"). A challenge
 * answered 404 (a PHP node without Stage 1) is the only answer on which it
 * registers the legacy way. Every request is held to DESIGN_PRINCIPLES §1
 * (§6), and nothing secret reaches the log (§11).
 *
 * lib/post's PostInterface, as app.js makes it (`{ url, identity, name }`),
 * runs against a scripted PHP node with its own Stage 1 code
 * (test_stage1_node.mjs). The backoff is post_interface_backoff.test.mjs's;
 * the page's side, exchange_stopped.test.mjs's.
 *
 * Run: node --test post_interface_signed.test.mjs
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Identity } from "./lib/reticulum/index.js";
import { fromHex, toHex, utf8 } from "./lib/reticulum/bytes.js";
import { PostInterface } from "./lib/post/post_interface.js";
import {
    SUPERSEDED_MESSAGE, captureLog, eventually, fakePage, fakeTimers, rawPacket, record, signedBytesOf, signingInterface, stage1Node, upSigned,
} from "./test_stage1_node.mjs";
import { settles, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const source = await readFile(new URL("./lib/post/post_interface.js", import.meta.url), "utf8");
const URL_BASE = "https://node.example/reticulum";
const LEGACY_METADATA = (hash) => ({ client: "rns-js", implementation: "PostInterface", mode: 1, identity_hash: hash });
const BACKOFF_FIRST_MS = PostInterface.BACKOFF_FIRST_SECONDS * 1000;

/** The interface stopped, once, saying `reason`, with nothing armed and nothing more asked of the PHP node.
 *  What it is asked after the stop ends by its own promises (start(), disconnect()'s last send), before the
 *  last looks. */
async function assertStopped(seen, iface, clock, node, reason, label) {
    await eventually(() => seen.stopped().length > 0, `${label}: stopped`);
    assert.deepEqual(seen.stopped(), [reason], `${label}: stopped once, saying why`);
    assert.equal(iface.stoppedReason, reason, label);
    assert.equal(clock.live().length, 0, `${label}: no backoff, nothing armed`);
    assert.equal(iface.isDown, true, `${label}: it carries nothing`);
    const asked = node.requests.length;
    iface.check("online");
    iface.check("visible");
    await iface.start();
    await settles(iface.disconnect(), `${label}: the stopped interface's last send`);
    assert.equal(node.requests.length, asked, `${label}: nothing more is asked of the PHP node, a check, a start, a disconnect or a goodbye included`);
    assert.deepEqual(seen.stopped(), [reason], `${label}: still once`);
}

// ── The constructor: an identity that signs, never a transit mode ──────────

test("the interface needs an identity that signs, and never registers in a transit mode", async () => {
    // The identity signs the registration and decrypts its session token
    // (§4, §5): one without its private key, or none, fails here, at once.
    const identity = await Identity.create();
    const make = (options) => () => new PostInterface({ url: URL_BASE, ...options });
    assert.throws(make({}), TypeError, "no identity");
    assert.throws(make({ identity: identity.publicOnly() }), TypeError, "an identity without its private key");
    assert.throws(make({ identity: { hashHex: identity.hashHex, publicKey: identity.publicKey } }), TypeError, "not an identity");
    for (const mode of [3, 5, 6]) assert.throws(make({ identity, mode }), TypeError, `transit mode ${mode}`);
    for (const mode of [1, 2, 4, 7]) assert.equal(make({ identity, mode })().mode, mode);
    const iface = make({ identity })();
    assert.equal(iface.identity, identity, "the identity that signs");
    assert.deepEqual([iface.url, iface.name, iface.mode], [URL_BASE, "Retichat Web", 1]);
});

// ── Challenge, sign, decrypt ───────────────────────────────────────────────

test("challenge, sign, decrypt: the registration is signed over §4.2's bytes, the token is the one the PHP node encrypted, and no secret is logged", async (t) => {
    const lines = captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const identity = await Identity.create();
    const hash = identity.hashHex;
    const iface = await signingInterface(identity);
    const seen = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();

    const asked = await node.pending("challenge");
    assert.deepEqual(asked.body, { public_key: toHex(identity.publicKey) }, "the challenge is asked by the public key");
    const { json: challenge } = await node.serve(asked);

    const registering = await node.pending("register");
    const body = registering.body;
    assert.deepEqual(Object.keys(body), ["name", "bitrate", "mtu", "metadata", "registration"]);
    assert.deepEqual([body.name, body.bitrate, body.mtu], ["Retichat Web", 1000000, 500]);
    assert.deepEqual(body.metadata, { client: "rns-js", implementation: "PostInterface", mode: 1 },
        "only signed metadata (and `implementation`): no identity_hash, no transport, no peer");
    assert.deepEqual(Object.keys(body.registration), ["version", "public_key", "challenge", "signature"]);
    assert.equal(body.registration.version, 1);
    assert.equal(body.registration.public_key, toHex(identity.publicKey));
    assert.equal(body.registration.challenge, challenge.challenge, "the challenge, verbatim");
    assert.equal(await identity.verify(signedBytesOf(body), fromHex(body.registration.signature)), true,
        "signed over §4.2's bytes, as the PHP node rebuilds them from the body");

    const { json: answer } = await node.serve(registering);
    assert.equal("session_token" in answer, false, "a signed registration's answer has no plaintext token (§5)");
    const exchanging = await node.pending("exchange");
    const row = node.rows.get(hash);
    assert.equal(row.count, 1, "the registration moved the row's count (§4.4)");
    assert.equal(exchanging.body.interface_id, answer.interface_id);
    assert.equal(exchanging.body.session_token, row.token, "the token the PHP node encrypted, decrypted");
    await node.serve(exchanging);
    await eventually(() => seen.kinds().includes("up"), "up");
    assert.deepEqual(seen.kinds(), ["registered", "up"]);
    assert.equal(clock.armed().ms, 1000, "polls on the node's idle interval");

    // §11: never a token, a challenge or a signature in a log line.
    for (const [what, secret] of [["the session token", row.token], ["the challenge", challenge.challenge],
        ["the signature", body.registration.signature], ["the encrypted token", answer.session_token_encrypted]]) {
        assert.equal(lines.some((line) => line.text.includes(secret)), false, `${what} is in no log line`);
    }
    assert.ok(lines.some((line) => /registered \(signed\): [0-9a-f]{8}…/.test(line.text)), "the interface id, 8 hex");
});

test("409 stale_challenge: one new challenge and one more registration, which connects", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "exchange"] });
    const identity = await Identity.create();
    const iface = await signingInterface(identity);
    const seen = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();

    const first = await node.pending("register");
    node.supersede(identity.hashHex); // another tab or device binds between this challenge and this registration
    assert.equal((await node.serve(first)).json.error, "stale_challenge");
    const second = await node.pending("register");
    assert.notEqual(second.body.registration.challenge, first.body.registration.challenge, "a new challenge, at the count that moved");
    assert.equal((await node.serve(second)).status, 200);
    await eventually(() => seen.kinds().includes("up"), "up");
    assert.deepEqual(seen.stopped(), [], "no stop");
    assert.deepEqual([node.count("challenge"), node.count("register")], [2, 2]);
    assert.deepEqual(seen.kinds(), ["registered", "up"], "no down: the extra round is the protocol, not a failure");
    assert.equal(clock.armed().ms, 1000);
});

test("409 stale_challenge twice: the interface stops with its own text, with no backoff", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge"] });
    const identity = await Identity.create();
    const hash = identity.hashHex;
    const iface = await signingInterface(identity);
    const seen = record(iface);
    iface.start();

    for (let round = 0; round < 2; round++) {
        const registering = await node.pending("register");
        node.supersede(hash);
        assert.equal((await node.serve(registering)).json.error, "stale_challenge");
    }
    await assertStopped(seen, iface, clock, node, PostInterface.STOP_STALE_CHALLENGE, "two stale challenges");
    assert.equal(PostInterface.STOP_STALE_CHALLENGE, "Another registration of this identity got in first. Reload to connect here.");
    assert.deepEqual([node.count("challenge"), node.count("register"), node.count("exchange")], [2, 2, 0]);
});

test("the extra round is the interface's until a registration succeeds: 409, then a 503 or an abort, then the next attempt's 409 stops", async (t) => {
    // Until the review of stage1-sign (2026-10-14) the extra round was one
    // attempt's: a 503 or an abort in it, then the next attempt's 409,
    // earned a second, and so on for every failure in between.
    const STALE = { error: "stale_challenge", message: "The challenge is no longer valid; ask for a new one." };
    const ends = [
        ["a 503", async (iface, node, clock) => {
            (await node.pending("challenge")).respond(503, { error: "busy", message: "Busy." });
            const wait = await clock.next("the backoff armed");
            assert.equal(wait.ms, BACKOFF_FIRST_MS, "a 503 in the extra round backs off");
            clock.fire(wait);
        }],
        ["an abort", async (iface, node) => {
            await node.pending("challenge");
            iface.check("online");   // aborts it; the next attempt is at once
        }],
    ];
    for (const [label, end] of ends) {
        await t.test(label, async (t) => {
            captureLog(t);
            const clock = fakeTimers(t);
            const node = stage1Node(t);
            const iface = await signingInterface();
            const seen = record(iface);
            iface.start();
            await node.serve(await node.pending("challenge"));
            (await node.pending("register")).respond(409, STALE);   // the extra round is taken
            await end(iface, node, clock);
            await node.serve(await node.pending("challenge"));
            (await node.pending("register")).respond(409, STALE);
            await assertStopped(seen, iface, clock, node, PostInterface.STOP_STALE_CHALLENGE, `409, ${label}, 409`);
            assert.deepEqual([node.count("challenge"), node.count("register")], [3, 2], "one extra round in all");
        });
    }
});

test("a registration that succeeds gives the extra round back: a 409 after it, and after a 401, earns its own", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "exchange"] });
    const identity = await Identity.create();
    const hash = identity.hashHex;
    const iface = await signingInterface(identity);
    const seen = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();
    for (const round of ["the first registration", "the registration after a 401"]) {
        const registering = await node.pending("register");
        node.supersede(hash);
        assert.equal((await node.serve(registering)).json.error, "stale_challenge", round);
        assert.equal((await node.serve(await node.pending("register"))).status, 200, `${round}: its extra round connects`);
        await eventually(() => iface.isUp, `${round}: up`);
        if (round === "the first registration") {
            node.forget(hash);   // the next exchange is answered 401: it registers again, at once
            clock.fire(await clock.next("the poll armed"));
        }
    }
    assert.deepEqual(seen.stopped(), []);
    assert.equal(node.count("register"), 4);
});

test("a registration abandoned by check() that binds between the new challenge and the new registration still connects, with no stop", async (t) => {
    // §4.3: the page gave up on it, the PHP node completed it anyway, after
    // the page's next challenge was made: that registration's 409 earns the
    // one more round, and the round connects.
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "exchange"] });
    const identity = await Identity.create();
    const iface = await signingInterface(identity);
    const seen = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();

    const abandoned = await node.pending("register");
    iface.check("online");
    assert.equal(abandoned.signal.aborted, true, "the check ends the registration in flight");
    const again = await node.pending("register");   // its challenge was made at count 0
    assert.equal((await node.serve(abandoned)).status, 200, "the abandoned registration reaches the PHP node anyway and binds (count 0 → 1)");
    assert.equal((await node.serve(again)).json.error, "stale_challenge");
    const third = await node.pending("register");
    assert.equal((await node.serve(third)).status, 200);
    await eventually(() => seen.kinds().includes("up"), "up");
    assert.deepEqual(seen.stopped(), [], "no stop");
    assert.deepEqual([node.count("challenge"), node.count("register")], [3, 3]);
    assert.equal(node.rows.get(identity.hashHex).count, 2);
    assert.equal(clock.armed().ms, 1000);
});

// ── Superseded (§8) ────────────────────────────────────────────────────────

test("Superseded: the interface stops with §8's message, reports what it held lost, and takes nothing more", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface, events, hash } = await upSigned(t, node, clock);

    node.supersede(hash); // another tab or device of this identity connected: newest wins
    const a = await rawPacket(0xa1);
    const b = await rawPacket(0xb2);
    iface.send(a.raw, a.hash);
    const exchanging = await node.pending("exchange");
    assert.equal(exchanging.body.packets.length, 1);
    iface.send(b.raw, b.hash); // queued behind the exchange in flight
    assert.equal((await node.serve(exchanging)).json.error, "session_superseded");

    await eventually(() => events.lost().length === 1, "lost");
    assert.deepEqual(events.stopped(), [PostInterface.STOP_SUPERSEDED]);
    assert.equal(PostInterface.STOP_SUPERSEDED, SUPERSEDED_MESSAGE, "§8's message");
    assert.deepEqual(events.lost()[0], { hashes: [a.hash, b.hash], abandoned: false, unsent: [b.hash], reason: SUPERSEDED_MESSAGE },
        "the batch it carried and the queue behind it, saying why; only the queue went into no request");
    assert.deepEqual(events.kinds(), ["registered", "up", "down", "stopped", "lost"],
        "down, then stopped, then what it lost");
    assert.equal(events.events.find((e) => e.kind === "down").detail, SUPERSEDED_MESSAGE, "the down says the stop's reason");

    // A packet handed to it now fails its send at once, saying why, and is never sent (spec §14).
    const c = await rawPacket(0xc3);
    const asked = node.requests.length;
    assert.throws(() => iface.send(c.raw, c.hash), (e) => e.code === "no-interface" && e.message === SUPERSEDED_MESSAGE);
    // Refused within send(): nothing of it was queued.
    assert.equal(events.lost().length, 1, "refused, not taken and lost");
    assert.equal(node.requests.length, asked, "nothing is sent for it");
    assert.equal(iface.isRegistered, false, "the superseded token is no one's");
    await assertStopped(events, iface, clock, node, SUPERSEDED_MESSAGE, "superseded");
    assert.equal(node.count("goodbye"), 0, "no goodbye with a superseded token");
});

test("a tab superseded twice while hidden, woken by \"visible\", stops with §8's message and never registers", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const page = fakePage(t);
    const node = stage1Node(t);
    const { iface, events, hash } = await upSigned(t, node, clock);
    node.supersede(hash);
    node.supersede(hash);
    page.visible();
    await node.serveNext("exchange");
    await assertStopped(events, iface, clock, node, PostInterface.STOP_SUPERSEDED, "woken by visible");
    assert.deepEqual([node.count("challenge"), node.count("register")], [1, 1], "it never registers again");
});

// ── Stops (§10) ────────────────────────────────────────────────────────────

test("terminal codes stop with no backoff, each saying the PHP node's message, never its code", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const cases = [
        ["challenge", 400, "bad_challenge_request"],
        ["challenge", 429, "too_many"],          // a 4xx §10 does not list, on the challenge: stops, says why
        ["register", 400, "bad_registration"],
        ["register", 400, "unsigned_metadata"],
        ["register", 400, "identity_hash_mismatch"],
        ["register", 400, "unknown_client"],
        ["register", 400, "transit_mode_not_allowed"],
        ["register", 400, "metadata_not_allowed"],
        ["register", 403, "bad_registration_signature"],
        ["register", 403, "identity_requires_signature"],
        ["register", 403, "signature_required"],
        ["register", 404, "not_found"],          // only the challenge's 404 means "no Stage 1"
    ];
    for (const [where, status, code] of cases) {
        const label = `${where} ${status} ${code}`;
        const node = stage1Node(t, { auto: where === "register" ? ["challenge"] : [] });
        const iface = await signingInterface();
        const seen = record(iface);
        iface.start();
        const message = `The PHP node says no (${label}).`;
        (await node.pending(where)).respond(status, { error: code, message });
        await assertStopped(seen, iface, clock, node, message, label);
        assert.deepEqual(seen.kinds().slice(-2), ["down", "stopped"], `${label}: down, then stopped`);
        assert.equal(seen.kinds().filter((kind) => kind === "down").length, 1, `${label}: one down`);
        assert.equal(node.count("exchange"), 0, label);
        assert.equal(node.count("register"), where === "register" ? 1 : 0, `${label}: never the legacy registration`);
    }

    // A refusal without a message for a person: the interface's own sentence, never the code.
    const node = stage1Node(t, { auto: ["challenge"] });
    const iface = await signingInterface();
    const seen = record(iface);
    iface.start();
    (await node.pending("register")).respond(400, { error: "bad_registration" });
    await assertStopped(seen, iface, clock, node, PostInterface.STOP_REFUSED, "no message");
    assert.doesNotMatch(PostInterface.STOP_REFUSED, /bad_registration/);
});

test("each stop emits \"stopped\" once: after a network failure then 409 Superseded, and after a 401 then two 409 stale_challenge", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);

    // A network failure (down, the backoff), then Superseded.
    let node = stage1Node(t);
    let up = await upSigned(t, node, clock);
    clock.fire(clock.armed());
    (await node.pending("exchange")).fail();
    await eventually(() => up.iface.isDown, "down");
    node.supersede(up.hash);
    clock.fire(await clock.next());
    await node.serveNext("exchange");
    await assertStopped(up.events, up.iface, clock, node, PostInterface.STOP_SUPERSEDED, "failure, then superseded");
    assert.deepEqual(up.events.kinds(), ["registered", "up", "down", "stopped"], "down said once, for the failure; the stop says the rest, once");

    // A 401 (the PHP node forgot the session), then two stale challenges.
    node = stage1Node(t, { auto: ["challenge"] });
    up = await upSigned(t, node, clock);
    node.forget(up.hash);
    clock.fire(clock.armed());
    await node.serveNext("exchange"); // 401
    for (let round = 0; round < 2; round++) {
        const registering = await node.pending("register");
        node.supersede(up.hash);
        assert.equal((await node.serve(registering)).json.error, "stale_challenge");
    }
    await assertStopped(up.events, up.iface, clock, node, PostInterface.STOP_STALE_CHALLENGE, "401, then two stale challenges");
    assert.deepEqual(up.events.kinds(), ["registered", "up", "down", "stopped"]);
});

test("a stop sets its state, then emits down, unless already down, then stopped: a check() or a start() in a down handler does nothing", async (t) => {
    // A page that hears "down" and not "stopped" shows offline, not
    // "connecting" for good: so the down comes first, and finds the
    // interface stopped already (the review of stage1-sign, 2026-10-14).
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface, events, hash } = await upSigned(t, node, clock);
    const inDown = [];
    const starts = []; // what start() gives in the handler: the end of what it does
    iface.on("down", (reason) => {
        inDown.push({ reason, stopped: iface.stoppedReason, down: iface.isDown });
        iface.check("online");
        starts.push(iface.start());
    });

    node.supersede(hash);
    clock.fire(clock.armed());
    const exchanging = await node.pending("exchange");
    const asked = node.requests.length;
    assert.equal((await node.serve(exchanging)).json.error, "session_superseded");
    await eventually(() => events.stopped().length === 1, "stopped");
    await settles(Promise.all(starts), "the down handler's start()");
    assert.deepEqual(events.kinds(), ["registered", "up", "down", "stopped"], "down, once, then stopped");
    assert.deepEqual(inDown, [{ reason: PostInterface.STOP_SUPERSEDED, stopped: PostInterface.STOP_SUPERSEDED, down: true }],
        "the down handler finds the interface stopped already, and the down says why");
    assert.equal(node.requests.length, asked, "its check() and start() asked nothing of the PHP node");
    assert.equal(clock.live().length, 0, "and armed nothing");
    assert.deepEqual(events.stopped(), [PostInterface.STOP_SUPERSEDED], "stopped once");
});

// ── The legacy registration, only after a challenge 404 ───────────────────

test("a challenge answered 404 (a PHP node without Stage 1) leads to the legacy registration, and only that", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { stage1: false });
    const identity = await Identity.create();
    const hash = identity.hashHex;
    const iface = await signingInterface(identity);
    const seen = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();

    assert.equal((await node.serve(await node.pending("challenge"))).status, 404);
    const registering = await node.pending("register");
    assert.deepEqual(registering.body, { name: "Retichat Web", bitrate: 1000000, mtu: 500, metadata: LEGACY_METADATA(hash) },
        "the unsigned registration, by identity hash");
    const { json: answer } = await node.serve(registering);
    const exchanging = await node.pending("exchange");
    assert.equal(exchanging.body.session_token, answer.session_token, "the legacy answer's token, in plain text");
    await node.serve(exchanging);
    await eventually(() => seen.kinds().includes("up"), "up");
    assert.deepEqual(seen.kinds(), ["registered", "up"]);
    assert.equal(clock.armed().ms, 1000);
});

// ── Session lost (§7) ──────────────────────────────────────────────────────

test("a 401 registers again, signed, at once; a 401 on that new session's first exchange stops", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const { iface, events, hash } = await upSigned(t, node, clock);

    node.forget(hash);
    clock.fire(clock.armed());
    assert.equal((await node.serve(await node.pending("exchange"))).status, 401);
    const asked = await node.pending("challenge");
    assert.equal(clock.live().length, 0, "at once: no backoff");
    await node.serve(asked);
    const registering = await node.pending("register");
    assert.ok(registering.body.registration, "signed");
    await node.serve(registering);
    const first = await node.pending("exchange");
    assert.equal(first.body.session_token, node.rows.get(hash).token, "the new session");
    first.respond(401, { error: "unauthorized", message: "Unknown interface or session." }); // dropped as soon as it was made
    await assertStopped(events, iface, clock, node, PostInterface.STOP_DROPPED, "401 on the new session's first exchange");
    assert.equal(PostInterface.STOP_DROPPED, "The PHP node dropped this connection as soon as it was made. Reload to connect.");
    assert.deepEqual([node.count("challenge"), node.count("register")], [2, 2], "one registration per 401");
    assert.deepEqual(events.kinds(), ["registered", "up", "down", "registered", "stopped"]);
});

test("a page that signs but registered the legacy way (its challenge answered 404) is a page older than Stage 1 there: a 401 on its new session's first exchange does not stop it (§8)", async (t) => {
    // §8: such a page is in the same position at that PHP node as old
    // pages, which keep evicting each other with every 401, as before Stage
    // 1. Until the review of stage1-sign (2026-10-14) it stopped, so a
    // stranger's legacy registration of its identity hash could stop it.
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { stage1: false, auto: ["challenge"] });
    const identity = await Identity.create();
    const hash = identity.hashHex;
    const iface = await signingInterface(identity);
    const events = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();
    assert.deepEqual((await node.pending("register")).body.metadata, LEGACY_METADATA(hash), "the legacy registration");
    await node.serveNext("register");
    await node.serveNext("exchange");
    await eventually(() => iface.isUp, "up");

    node.forget(hash);
    clock.fire(clock.armed());
    assert.equal((await node.serve(await node.pending("exchange"))).status, 401);
    await node.serveNext("register");   // at once
    (await node.pending("exchange")).respond(401, { error: "unauthorized" });   // the new session's first exchange
    const wait = await clock.next("the next attempt armed");
    assert.equal(wait.ms, BACKOFF_FIRST_MS, "the run's second 401 waits the backoff, as before Stage 1");
    assert.deepEqual(events.stopped(), [], "not stopped");

    clock.fire(wait);
    await node.serveNext("register");
    await node.serveNext("exchange");
    await eventually(() => iface.isUp, "up again");
    assert.deepEqual(events.stopped(), []);
    assert.deepEqual([node.count("challenge"), node.count("register")], [3, 3], "each registration after its own challenge 404");
});

test("a 401 acts on the status alone, whatever the answer's text", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t, { auto: ["challenge", "register"] });
    const { iface, events } = await upSigned(t, node, clock);
    clock.fire(clock.armed());
    (await node.pending("exchange")).respond(401, { error: "Something else entirely" });
    await node.serveNext("exchange");
    await eventually(() => iface.isUp && events.kinds().at(-1) === "up", "up again");
    assert.equal(node.count("register"), 2, "registered again");
    assert.doesNotMatch(source, /\.includes\(['"]Invalid interface credentials['"]\)/, "no match on the text");
});

// ── The answer (§5) ────────────────────────────────────────────────────────

test("a token that does not decrypt to this identity, or an answer naming another identity hash, stops; a plaintext token is never read", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const stranger = await Identity.create();
    const encryptedTo = async (identity, text) => toHex(await identity.encrypt(utf8(text)));
    const cases = [
        ["encrypted to another identity", async (a) => ({ ...a, session_token_encrypted: await encryptedTo(stranger, "a".repeat(64)) })],
        ["one ciphertext bit flipped (HMAC)", async (a) => {
            const blob = fromHex(a.session_token_encrypted);
            blob[60] ^= 0x01;
            return { ...a, session_token_encrypted: toHex(blob) };
        }],
        ["not 64 lower-case hex", async (a, identity) => ({ ...a, session_token_encrypted: await encryptedTo(identity, "A".repeat(64)) })],
        ["a short token", async (a, identity) => ({ ...a, session_token_encrypted: await encryptedTo(identity, "a".repeat(32)) })],
        ["another identity hash", async (a) => ({ ...a, identity_hash: stranger.hashHex })],
        ["a plaintext token instead", async (a) => {
            const { session_token_encrypted, ...rest } = a;
            return { ...rest, session_token: "b".repeat(64) };
        }],
        ["a plaintext token beside one that does not decrypt", async (a) => ({ ...a, session_token: "b".repeat(64),
            session_token_encrypted: await encryptedTo(stranger, "b".repeat(64)) })],
    ];
    for (const [label, alter] of cases) {
        const node = stage1Node(t, { auto: ["challenge"] });
        const identity = await Identity.create();
        const iface = await signingInterface(identity);
        const seen = record(iface);
        iface.start();
        const registering = await node.pending("register");
        const real = await node.serve({ ...registering, respond() {} }); // the PHP node's own answer, kept from the browser
        registering.respond(200, await alter(real.json, identity));
        await assertStopped(seen, iface, clock, node, PostInterface.STOP_BAD_ANSWER, label);
        assert.equal(node.count("exchange"), 0, `${label}: no exchange with it`);
        assert.equal(iface.isRegistered, false, label);
    }

    // A challenge for another identity is no challenge for this one.
    const node = stage1Node(t);
    const iface = await signingInterface();
    const seen = record(iface);
    iface.start();
    (await node.pending("challenge")).respond(200, { status: "challenge", version: 1, identity_hash: stranger.hashHex, challenge: "c".repeat(96) });
    await assertStopped(seen, iface, clock, node, PostInterface.STOP_BAD_ANSWER, "a challenge for another identity");
    assert.equal(node.count("register"), 0);
});

// ── §6: every request held to DESIGN_PRINCIPLES §1 ─────────────────────────

test("§6's assertions: an answer later than 5 s is a §1 violation, said once per request with its time and no secret, and still decides; the keepalive goodbye included", async (t) => {
    const lines = captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const identity = await Identity.create();
    const iface = await signingInterface(identity);
    const seen = record(iface);
    t.after(() => { iface.disconnect(); });
    // The watch's own line (no answer 5 s after the send) runs on virtual
    // time in post_interface_answer_rule.test.mjs; here its timers are
    // captured apart (fakeTimers) and only the late answer's line is said.
    const violations = () => lines.filter((line) => line.level === "error" && line.text.startsWith("Too slow: "));
    const late = (what, status, s) => new RegExp(`^Too slow: the ${what} request to the PHP node was answered \\(HTTP ${status}\\) ${s} s after it was sent$`);

    iface.start();
    const asked = await node.pending("challenge");
    clock.advance(5_000); // exactly 5 s: in time
    const { json: challenge } = await node.serve(asked);
    const registering = await node.pending("register");
    clock.advance(5_001);
    await node.serve(registering);
    const exchanging = await node.pending("exchange");
    clock.advance(6_000);
    await node.serve(exchanging);
    await eventually(() => iface.isUp, "each late answer still decided: up");
    assert.equal(violations().length, 2);
    assert.match(violations()[0].text, late("registration", 200, "5.001"));
    assert.match(violations()[1].text, late("exchange", 200, "6.000"));
    assert.deepEqual(clock.watches(), [], "each answer ended its request's watch");

    // A late failure is said, and decides: down.
    clock.fire(clock.armed());
    const slow = await node.pending("exchange");
    clock.advance(7_000);
    slow.respond(503, { error: "busy", message: "Busy." });
    await eventually(() => iface.isDown, "down");
    assert.equal(violations().length, 3);
    assert.match(violations()[2].text, late("exchange", 503, "7.000"));
    clock.fire(await clock.next());
    await node.serve(await node.pending("exchange"));
    await eventually(() => iface.isUp, "up again");

    // The keepalive goodbye, where the browser has no sendBeacon.
    assert.equal(iface.beacon, null, "(this interface has no beacon)");
    assert.equal(iface.goodbye(), true);
    const goodbye = await node.pending("goodbye");
    assert.equal(goodbye.keepalive, true);
    clock.advance(9_000);
    assert.equal((await node.serve(goodbye)).status, 200, "the goodbye is answered, late");
    await eventually(() => violations().length === 4, "the goodbye's violation");
    assert.match(violations()[3].text, late("goodbye", 200, "9.000"));
    assert.deepEqual(clock.watches(), [], "the goodbye's answer ended its watch");

    const row = node.rows.get(identity.hashHex);
    for (const secret of [row.token, challenge.challenge, registering.body.registration.signature]) {
        assert.equal(violations().some((line) => line.text.includes(secret)), false, "no secret in a §1 line");
    }
    assert.deepEqual(seen.stopped(), []);

    // Both "Too slow" lines (the watch's and the late answer's) carry the
    // NEVER REMOVE EVER comment, and every request goes through both.
    const marked = source.match(/\/\/ NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged \(spec\/POST\.md §14\)\.\n\s+this\.log\('error', `Too slow: /g) ?? [];
    assert.equal(marked.length, 2, "the watch's line and the late answer's");
    assert.equal((source.match(/this\.log\('error', `Too slow: /g) ?? []).length, 2, "every \"Too slow\" line is marked");
    assert.equal([...source.matchAll(/\bthis\.fetch\(/g)].length, 2, "one fetch for every request, and the keepalive goodbye's");
    assert.match(source, /\/\/ NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged \(spec\/POST\.md §14\)\.\n\s+const watch = this\._watch\(what\);\n\s+let resp;/, "every request is watched from its send");
    assert.match(source, /\/\/ NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged \(spec\/POST\.md §14\)\.\n\s+const watch = this\._watch\('goodbye'\);\n\s+this\.fetch\(url, \{[^\n]*keepalive: true \}\)\.then\(\n\s+\(resp\) => \{\n\s+this\._unwatch\(watch\);\n\s+this\._answered\('goodbye', sentAt, resp && resp\.status\);\n\s+\},\n\s+\(\) => this\._unwatch\(watch\),/,
        "the keepalive goodbye too");
});

test("an answer that is not JSON is logged with its hex runs cut out before the excerpt is cut: a run crossing the 200th character logs no hex", async (t) => {
    // §11: no token, challenge or signature an error page echoes reaches the
    // log. Cut to 200 characters first (until the review of stage1-sign,
    // 2026-10-14), this run's first 10 digits were logged: too short, by
    // then, to be cut out.
    const lines = captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const iface = await signingInterface();
    t.after(() => { iface.disconnect(); });
    iface.start();
    const page = `${"x".repeat(190)}${"a1".repeat(32)}${"y".repeat(40)}`;   // 64 hex digits from the 191st character
    (await node.pending("challenge")).respondText(200, page);
    assert.equal((await clock.next("the backoff armed")).ms, BACKOFF_FIRST_MS);
    const logged = lines.filter((line) => line.text.includes("is not JSON (HTTP"));
    assert.equal(logged.length, 1, "the one line with the excerpt");
    assert.match(logged[0].text, /\(HTTP 200, 294 bytes\): x{190}\[hex\]y{5}$/, "the run cut out, then the first 200 characters");
    assert.doesNotMatch(logged[0].text, /[0-9a-fA-F]{8,}/, "no hex of the run");
});

// ── The session stays in memory ─────────────────────────────────────────────

/** A localStorage for the test: its items, and every key written. */
function fakeStorage(t) {
    const items = new Map();
    const writes = [];
    const storage = {
        getItem: (key) => (items.has(key) ? items.get(key) : null),
        setItem: (key, value) => { writes.push(key); items.set(key, String(value)); },
        removeItem: (key) => { items.delete(key); },
        clear: () => items.clear(),
        key: (i) => [...items.keys()][i] ?? null,
        get length() { return items.size; },
    };
    const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
    Object.defineProperty(globalThis, "localStorage", { value: storage, configurable: true, writable: true });
    t.after(() => {
        if (original) Object.defineProperty(globalThis, "localStorage", original);
        else delete globalThis.localStorage;
    });
    return { items, writes };
}

test("the session token stays in memory: after a registration and an exchange storage holds no token", async (t) => {
    // Until the review of stage1-sign (2026-10-14) the registration, and an
    // exchange that changed the poll interval, wrote the session, its
    // decrypted token in plain text, to localStorage, and nothing read it.
    captureLog(t);
    const clock = fakeTimers(t);
    const { items, writes } = fakeStorage(t);
    const node = stage1Node(t, { auto: ["challenge"] });
    const identity = await Identity.create();
    const iface = await signingInterface(identity);
    t.after(() => { iface.disconnect(); });
    iface.start();
    await node.serve(await node.pending("register"));
    (await node.pending("exchange")).respond(200, { delivery_packets: [], idle_exchange_interval_ms: 2000 });
    await eventually(() => iface.isUp, "up");
    assert.equal((await clock.next("the poll armed")).ms, 2000, "the new poll interval");
    const token = node.rows.get(identity.hashHex).token;
    assert.equal(iface.sessionToken, token, "the session, in memory");
    assert.deepEqual(writes, [], "nothing written to storage");
    assert.equal(items.size, 0, "storage holds no token");
});

test("a beacon goodbye has no answer to time: the stale sweep is its backstop", async (t) => {
    captureLog(t);
    const clock = fakeTimers(t);
    const node = stage1Node(t);
    const beacons = [];
    const { iface } = await upSigned(t, node, clock, { beacon: (url, blob) => { beacons.push(url); return true; } });
    assert.equal(iface.goodbye(), true);
    assert.deepEqual(beacons, [`${URL_BASE}/v1/interfaces/goodbye`]);
    assert.equal(node.count("goodbye"), 0, "no fetch beside the beacon");
    assert.deepEqual(clock.watches(), [], "and nothing watched");
});
