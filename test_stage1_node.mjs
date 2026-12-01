/**
 * A scripted PHP node for the browser's Stage 1 tests
 * (Reticulum-post REGISTRATION-STAGE1.md: post_interface_signed.test.mjs,
 * post_interface_backoff.test.mjs, post_interface_answer_rule.test.mjs,
 * goodbye_beacon.test.mjs, exchange_stopped.test.mjs), for lib/post's
 * PostInterface.
 *
 * It keeps the state the PHP node keeps and answers as §3 to §8 say, by its
 * own code, not the browser's: a stateless HMAC challenge over the row's
 * registration count (§3), the signed bytes rebuilt from the received body
 * and the signature checked against the registering key (§4.2, §4.3), the
 * session token encrypted to that key as Reticulum encrypts to an identity
 * (§5), and the session checks of the exchange and the goodbye (§7, §8).
 * The node's signature check and encryption are lib/reticulum's Identity,
 * which Reticulum-post's vectors hold to stock RNS. With `stage1: false` it
 * is a PHP node without Stage 1: the challenge is answered 404 and only the
 * legacy registration exists.
 *
 * Every request waits for the test, which answers it as this node would
 * (`await node.serve(request)`) or with any status and body
 * (`request.respond`), or fails it as the network would (`request.fail`);
 * `auto` names the paths served as soon as they are asked. No clock decides
 * anything: the interface's clock (its `clock` option) is fakeTimers', whose
 * timers are captured and fired by hand, and whose time moves only when the
 * test moves it.
 *
 * The interfaces these tests make (signingInterface, upSigned) take what the
 * test set up last: fakeTimers' clock, stage1Node's fetch, fakePage's page,
 * captureLog's log; each is undone after its test.
 */
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { Identity } from "./lib/reticulum/index.js";
import { concat, fromHex, toHex, utf8 } from "./lib/reticulum/bytes.js";
import { packetHash } from "./lib/reticulum/packet.js";
import { PostInterface } from "./lib/post/post_interface.js";
import { WAIT_BOUND_MS } from "./test_app_source.mjs";

const realSetTimeout = globalThis.setTimeout;
export const tick = () => new Promise((resolve) => realSetTimeout(resolve, 0));

/**
 * For a check that nothing more happens: every microtask queued so far, and
 * every one they queue, has run (one turn of the event loop drains them all).
 * Exact, never a guess at time, where what could still happen runs on
 * microtasks alone: the interface on fakeTimers' clock and this node's fetch,
 * which answers only when the test serves a request, or fails it when its
 * signal aborts. Not for anything that takes real time (WebCrypto): wait for
 * that by its own event (eventually).
 */
export const microtasksRun = () => new Promise((resolve) => realSetTimeout(resolve, 0));

/** Wait for `probe` to return something truthy, looked at between turns of the event loop. Its bound is real
 *  time (test_app_source.mjs WAIT_BOUND_MS), a failure mechanism only: a count of turns measures no time, and
 *  on a loaded machine the interface's WebCrypto work can outlast any count. */
export async function eventually(probe, what, ms = WAIT_BOUND_MS) {
    for (const started = Date.now(); ;) {
        const value = probe();
        if (value) return value;
        if (Date.now() - started > ms) throw new Error(`never happened within ${ms / 1000} s (real time): ${what}`);
        await tick();
    }
}

/** What the next interface is made with: the test's clock, fetch, page and log, as set up last. */
const current = { clock: null, fetch: null, page: null, log: null };
function setCurrent(t, key, value) {
    const before = current[key];
    current[key] = value;
    t.after(() => { current[key] = before; });
}

/** The §1 watch's timer: PostInterface arms it 5 s and 1 ms after each send (its "no answer" line). */
const WATCH_SECONDS = PostInterface.ANSWER_SECONDS + 0.001;

/**
 * The interface's clock, by hand: every timer it arms is captured and fired
 * by the test (`fire`), and its time moves only by `advance(ms)`. The §1
 * watch's timers are captured apart, in `watches`: they pace nothing, so
 * live() and armed() are the attempts' alone (the poll, the backoff).
 * post_interface_answer_rule.test.mjs runs the watch on lib/reticulum's
 * VirtualClock. Each timer carries `seconds` and `ms`.
 */
export function fakeTimers(t) {
    const timers = [];
    const watches = [];
    let now = 1_000_000;
    const clock = {
        now: () => now,
        after(seconds, fn) {
            const timer = { fn, seconds, ms: Math.round(seconds * 1000), cleared: false, fired: false };
            timer.cancel = () => { timer.cleared = true; };
            (seconds === WATCH_SECONDS ? watches : timers).push(timer);
            return timer;
        },
    };
    setCurrent(t, "clock", clock);
    const live = () => timers.filter((x) => !x.cleared && !x.fired);
    return {
        clock,
        timers,
        live,
        /** The §1 watches still armed: each a request to the PHP node not yet answered. */
        watches: () => watches.filter((x) => !x.cleared && !x.fired),
        /** The one armed timer. */
        armed() {
            assert.equal(live().length, 1, `one armed timer, got ${live().map((x) => x.ms)}`);
            return live()[0];
        },
        /** Wait until a timer is armed, and return it (the only one). */
        async next(what = "the next attempt armed") {
            await eventually(() => live().length > 0, what);
            return this.armed();
        },
        fire(timer) { timer.fired = true; timer.fn(); },
        /** Move the clock's time on by `ms`, firing nothing. */
        advance(ms) { now += ms / 1000; },
    };
}

/** The next interfaces run on `clock` (lib/reticulum's VirtualClock, say) in place of fakeTimers'. */
export function useClock(t, clock) {
    setCurrent(t, "clock", clock);
}

/** The next interfaces log to `log` (`(level, message, details) => void`). */
export function useLog(t, log) {
    setCurrent(t, "log", log);
}

/** Every line the interface logs (its `log` option), kept and not printed: [{ level, text }], `level` one of log, warn, error. */
export function captureLog(t) {
    const lines = [];
    setCurrent(t, "log", (level, message) => lines.push({ level: level === "warn" || level === "error" ? level : "log", text: String(message) }));
    return lines;
}

/** The page whose events the interface follows (its `page` option): a window and its document, on stand-ins. */
export function fakePage(t) {
    const document = Object.assign(new EventTarget(), { visibilityState: "visible" });
    const window = Object.assign(new EventTarget(), { document });
    setCurrent(t, "page", window);
    return {
        window, document,
        online: () => window.dispatchEvent(new Event("online")),
        visible: () => { document.visibilityState = "visible"; document.dispatchEvent(new Event("visibilitychange")); },
        pageshow: (persisted = true) => window.dispatchEvent(Object.assign(new Event("pageshow"), { persisted })),
        pagehide: (persisted = false) => window.dispatchEvent(Object.assign(new Event("pagehide"), { persisted })),
    };
}

export const SUPERSEDED_MESSAGE = "This identity connected from another tab or device. Reload to connect here.";

// ── The node's own Stage 1 code ────────────────────────────────────────────

const ascii = (text) => utf8(text);
const CHALLENGE_DOMAIN = ascii("reticulum-post/challenge/v1");
const REGISTER_DOMAIN = ascii("reticulum-post/register/v1");
const SIGNED_METADATA = ["client", "mode", "transport", "peer_url", "peer_interface_id", "peer_session_token"];
const hex = (value, length) => typeof value === "string" && value.length === length && /^[0-9a-f]+$/.test(value);
const lp = (bytes) => concat(Uint8Array.of(bytes.length >> 8, bytes.length & 0xff), bytes);
const u64be = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const u32be = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const refusal = (status, error, message) => ({ status, json: { error, message } });
/** RNS's identity hash: the first 16 bytes of the SHA-256 of the public key. */
const identityHashOf = (publicKey) => new Uint8Array(createHash("sha256").update(publicKey).digest().subarray(0, 16));

/** §4.2, rebuilt from a received body. */
export function signedBytesOf(body) {
    const m = body.metadata;
    const r = body.registration;
    return concat(
        lp(REGISTER_DOMAIN), lp(fromHex(r.challenge)), lp(fromHex(r.public_key)),
        lp(utf8(body.name)), lp(u64be(body.bitrate)), lp(u32be(body.mtu)), lp(utf8(m.client)),
        lp(Uint8Array.of(m.mode)), lp(utf8(m.transport ?? "")), lp(utf8(m.peer_url ?? "")),
        lp(utf8(m.peer_interface_id ?? "")), lp(utf8(m.peer_session_token ?? "")),
    );
}

/**
 * The scripted PHP node, answering every fetch the interface makes. Options:
 * `stage1` (default true): a node with Stage 1; false answers the challenge 404.
 * `auto`: the paths (without /v1/interfaces/) served at once, or true for all.
 * `honourAbort` (default true): false lets an aborted request still be served, as when its answer was on its way.
 * `onRequest(request)`: called as each request arrives, in place of `auto`, so that a test on virtual time
 * answers by its own timers (post_interface_answer_rule.test.mjs).
 * Its `fetch` is the one the next interface is made with; it is also the global fetch until the test ends.
 */
export function stage1Node(t, { stage1 = true, auto = [], honourAbort = true, onRequest = null } = {}) {
    const secret = randomBytes(32);
    const rows = new Map();          // identity hash (hex) → { count, interfaceId, token, signed }
    const byInterface = new Map();   // interface id → row
    const requests = [];
    const autoPaths = auto === true ? null : new Set(auto);
    let hashOnlyChallenges = 0;

    const mac = (H, count, nonce) => new Uint8Array(createHmac("sha256", secret).update(concat(CHALLENGE_DOMAIN, H, u64be(count), nonce)).digest());

    function challenge(body) {
        if (!stage1) return { status: 404, json: { error: "not_found" } };
        const keys = Object.keys(body ?? {});
        let H;
        if (keys.length === 1 && hex(body.public_key, 128)) H = identityHashOf(fromHex(body.public_key));
        else if (keys.length === 1 && hex(body.identity_hash, 32)) { H = fromHex(body.identity_hash); hashOnlyChallenges++; }
        else return refusal(400, "bad_challenge_request", "A challenge request carries exactly one public key or identity hash, in lower-case hex.");
        const nonce = new Uint8Array(randomBytes(16));
        const count = rows.get(toHex(H))?.count ?? 0;
        return { status: 200, json: { status: "challenge", version: 1, identity_hash: toHex(H),
            challenge: toHex(concat(nonce, mac(H, count, nonce))) } };
    }

    function bind(H, token, signed) {
        const key = toHex(H);
        let row = rows.get(key);
        if (!row) {
            row = { count: 0, interfaceId: randomBytes(16).toString("hex"), token: null, signed };
            rows.set(key, row);
            byInterface.set(row.interfaceId, row);
        }
        row.token = token;
        row.signed = row.signed || signed;
        if (signed) row.count++;
        return row;
    }

    async function register(body) {
        const settings = { idle_exchange_interval_ms: 1000, max_batch_packets: 64, max_packet_bytes: 500 };
        if (!body?.registration) {
            // A legacy registration (§4.6): its claimed identity, unproven.
            const claim = body?.metadata?.identity_hash;
            if (stage1 && hex(claim, 32) && rows.get(claim)?.signed) {
                return refusal(403, "identity_requires_signature", "This identity has signed its registration here; reload the page to connect.");
            }
            const token = randomBytes(32).toString("hex");
            const row = bind(fromHex(hex(claim, 32) ? claim : randomBytes(16).toString("hex")), token, false);
            return { status: 200, json: { status: "registered", interface_id: row.interfaceId, session_token: token, ...settings } };
        }
        if (!stage1) return { status: 400, json: { error: "Invalid registration" } };
        const r = body.registration;
        const m = body.metadata ?? {};
        // §4.3, in its order.
        if (Object.keys(r).sort().join() !== "challenge,public_key,signature,version" || r.version !== 1
            || !hex(r.challenge, 96) || !hex(r.public_key, 128) || !hex(r.signature, 128)
            || typeof body.name !== "string" || body.name === "" || !Number.isInteger(body.bitrate) || !Number.isInteger(body.mtu)
            || !Number.isInteger(m.mode) || m.mode < 1 || m.mode > 7 || typeof m.client !== "string" || m.client === "") {
            return refusal(400, "bad_registration", "The registration is malformed.");
        }
        if (Object.keys(m).some((k) => !SIGNED_METADATA.includes(k) && k !== "implementation" && k !== "identity_hash")) {
            return refusal(400, "unsigned_metadata", "The registration carries metadata its signature does not cover.");
        }
        const publicKey = fromHex(r.public_key);
        const identity = await Identity.fromPublicKey(publicKey);
        const H = identityHashOf(publicKey);
        if (m.identity_hash !== undefined && m.identity_hash !== toHex(H)) {
            return refusal(400, "identity_hash_mismatch", "The registration's identity hash is not its public key's.");
        }
        if (m.client !== "rns-js") return refusal(400, "unknown_client", "This client cannot register here.");
        if (![1, 2, 4, 7].includes(m.mode)) return refusal(400, "transit_mode_not_allowed", "A browser cannot register in a transit mode.");
        if (["transport", "peer_url", "peer_interface_id", "peer_session_token"].some((k) => m[k] !== undefined && m[k] !== null && m[k] !== "")) {
            return refusal(400, "metadata_not_allowed", "A browser's registration carries no transport and no peer.");
        }
        if (!(await identity.verify(signedBytesOf(body), fromHex(r.signature)))) {
            return refusal(403, "bad_registration_signature", "The registration's signature does not verify.");
        }
        const received = fromHex(r.challenge);
        const count = rows.get(toHex(H))?.count ?? 0;
        if (!timingSafeEqual(mac(H, count, received.subarray(0, 16)), received.subarray(16))) {
            return refusal(409, "stale_challenge", "The challenge is no longer valid; ask for a new one.");
        }
        const token = randomBytes(32).toString("hex");
        const encrypted = toHex(await identity.encrypt(utf8(token)));
        const row = bind(H, token, true);
        return { status: 200, json: { status: "registered", interface_id: row.interfaceId, identity_hash: toHex(H),
            session_token_encrypted: encrypted, ...settings } };
    }

    /** §7, §8: the session check of /exchange and /goodbye. */
    function session(body) {
        const row = byInterface.get(body?.interface_id);
        if (!row) return refusal(401, "unauthorized", "Unknown interface or session.");
        if (body.session_token === row.token) return null;
        if (row.signed) return refusal(409, "session_superseded", SUPERSEDED_MESSAGE);
        return refusal(401, "unauthorized", "Unknown interface or session.");
    }

    async function answerFor(path, body) {
        switch (path) {
            case "/v1/interfaces/challenge": return challenge(body);
            case "/v1/interfaces/register": return register(body);
            case "/v1/interfaces/exchange": return session(body) ?? { status: 200, json: { delivery_packets: [], idle_exchange_interval_ms: 1000 } };
            case "/v1/interfaces/goodbye": return session(body) ?? { status: 200, json: { status: "ok" } };
            default: return { status: 404, json: { error: "not_found" } };
        }
    }

    const fetch = (url, options) => new Promise((resolve, reject) => {
        const request = {
            path: new URL(url).pathname.replace(/^\/reticulum/, ""),
            body: JSON.parse(options.body),
            signal: options.signal,
            keepalive: options.keepalive === true,
            settled: false,
            answered: null,
            respond(status, json = {}) {
                if (request.settled) return;
                request.settled = true;
                request.answered = { status, json };
                resolve({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(json) });
            },
            respondText(status, text) {
                if (request.settled) return;
                request.settled = true;
                request.answered = { status, text };
                resolve({ ok: status >= 200 && status < 300, status, text: async () => text });
            },
            fail(message = "Failed to fetch") {
                if (request.settled) return;
                request.settled = true;
                reject(new TypeError(message));
            },
        };
        options.signal?.addEventListener("abort", () => {
            if (request.settled || !honourAbort) return;
            request.settled = true;
            reject(new DOMException("The operation was aborted.", "AbortError"));
        });
        requests.push(request);
        if (onRequest) onRequest(request);
        else if (node.isAuto(request.path.replace("/v1/interfaces/", ""))) node.serve(request);
    });
    const before = globalThis.fetch;
    globalThis.fetch = fetch;
    setCurrent(t, "fetch", fetch);
    t.after(() => { globalThis.fetch = before; });

    const node = {
        fetch,
        requests,
        rows,
        get hashOnlyChallenges() { return hashOnlyChallenges; },
        /** The next unanswered request to `path` (without the /v1/interfaces/ prefix). */
        pending: (path) => eventually(() => requests.find((r) => !r.settled && r.path === `/v1/interfaces/${path}`), `a ${path} request`),
        count: (path) => requests.filter((r) => r.path === `/v1/interfaces/${path}`).length,
        /** This path is served as soon as it is asked. */
        isAuto: (path) => autoPaths === null || autoPaths.has(path),
        /** Process `request` as this node would, its state changed whether or not the browser still waits for it, and answer it. */
        async serve(request) {
            const answer = await answerFor(request.path, request.body);
            request.respond(answer.status, answer.json);
            return answer;
        },
        /** Serve the next request to `path`. */
        async serveNext(path) {
            return node.serve(await node.pending(path));
        },
        /**
         * Another tab or device of the identity with this hash registers,
         * signed, and binds: the row's count moves, so every challenge made
         * before is stale (§3), and its token is replaced, so the session
         * that held it is superseded (§4.4, §8).
         */
        supersede(identityHashHex) {
            bind(fromHex(identityHashHex), randomBytes(32).toString("hex"), true);
        },
        /** The PHP node forgets the session (its stale sweep, a reset): the next exchange gets 401 (§7). */
        forget(identityHashHex) {
            const row = rows.get(identityHashHex);
            assert.ok(row, "a row to forget");
            byInterface.delete(row.interfaceId);
            rows.delete(identityHashHex);
        },
    };
    return node;
}

/**
 * A PostInterface that signs, made as app.js makes it (`{ url, identity,
 * name }`), on the test's clock, fetch, page and log. `identity` is made
 * when not given.
 */
export async function signingInterface(identity = null, { name = "Retichat Web", url = "https://node.example/reticulum", mode, beacon = null } = {}) {
    identity ??= await Identity.create();
    const options = { url, identity, name, beacon };
    if (mode !== undefined) options.mode = mode;
    for (const key of ["clock", "fetch", "page", "log"]) if (current[key]) options[key] = current[key];
    return new PostInterface(options);
}

/**
 * Start a signing PostInterface over `node` and serve it until its first
 * exchange is answered: an interface that is up. It is disconnected after
 * the test, without waiting: lib/post's disconnect() gives a promise that
 * settles once the exchange in flight has ended, which a request the test
 * left unanswered never does.
 */
export async function upSigned(t, node, clock, { identity = null, name = "Retichat Web", beacon = null } = {}) {
    identity ??= await Identity.create();
    const iface = await signingInterface(identity, { name, beacon });
    const events = record(iface);
    t.after(() => { iface.disconnect(); });
    iface.start();
    for (const path of ["challenge", "register", "exchange"]) {
        if (!node.isAuto(path)) await node.serveNext(path);
    }
    await eventually(() => iface.isUp && events.kinds().includes("up"), "up");
    assert.equal((await clock.next("the poll armed")).ms, 1000, "polls on the node's idle interval");
    return { iface, identity, events, hash: identity.hashHex };
}

/** A raw packet as the stack hands it to the interface (`send(raw, hashHex)`), and its full hash. */
export async function rawPacket(fill) {
    const raw = concat(Uint8Array.of(0x00, 0x00), new Uint8Array(16).fill(fill), Uint8Array.of(0x00), new Uint8Array(40).fill(fill));
    return { raw, hash: toHex(await packetHash(raw)) };
}

/** Every event the interface emits, in order. */
export function record(iface) {
    const events = [];
    for (const kind of ["registered", "up", "down", "lost", "stopped"]) {
        iface.on(kind, (detail) => events.push({ kind, detail }));
    }
    return {
        events,
        kinds: () => events.map((e) => e.kind),
        lost: () => events.filter((e) => e.kind === "lost").map((e) => e.detail),
        stopped: () => events.filter((e) => e.kind === "stopped").map((e) => e.detail),
    };
}
