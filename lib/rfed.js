/**
 * The device side of RFed's standard, version 3, for the web client: what a
 * device says to a node and what it reads back (RFed-spec-next RFed.md,
 * "the standard" below, cited by its sections).
 *
 * > See DESIGN_PRINCIPLES.md — must be considered on every reply.
 *
 * The forms are app-links src/rfed.rs's, which the iOS and Android apps use,
 * ported shape for shape (rfed.test.mjs holds its tests' vectors): the
 * node's announce (§2); the data of every request a device makes and the
 * form of every answer (§3.3); the hello and its answer (§3.1, §3.2), with
 * the differences a device sends after it (app-links rfed_app.rs
 * after_hello); the two pushes on the link and the device's answer to them
 * (§3.4); the stamp of a post (§4.2); the Distro's registration, its
 * announce and Distro Sync (§5). What the web does with them, and in which
 * order, is app.js's (RnsClient, "RFed version 3").
 *
 * Forms only: nothing here holds state or touches the network. Every
 * request's data is one msgpack value, packed here; bytes are always msgpack
 * `bin`, never a packed value inside a `bin` (CHECK_THESE_THINGS_FIRST §11).
 * Answers and pushes are read as the link hands them over, decoded
 * (lib/rns/link.js unpacks each with msgpackr): a `bin` is a Buffer, an
 * array an Array, a uint a number (a uint64 a BigInt), a str a string.
 * Bytes from elsewhere are decoded with decode(), which takes exactly one
 * value. Addresses are read as lowercase hex, as the web's stores keep
 * them; a request takes an address as 16 bytes or as 32 hex.
 *
 * A reading that is not an acceptance is { ok: false, kind, reason }:
 * kind "refused" with the node's own reason (`[false, reason]`),
 * "unreadable" with what was wrong (no form the standard gives for that
 * answer: a node of another version, or a fault at one end), or
 * "unanswered" (no answer came: the link did not come up, closed first, or
 * the request failed by its own events).
 *
 * MIT, like the rest of Retichat-js outside lib/rns. What is Reticulum's
 * and LXMF's is imported from lib/rns, not copied: msgpack, SHA-256, the
 * destination hash, and LXMF's stamper for a post's stamp. Nothing here
 * touches a Node-only global at module load, nor calls into lib/rns then:
 * in a browser its hashes need the global Buffer, which app.js sets only
 * once every import has run.
 */
import { Buffer } from "buffer";
import MsgPack from "./rns/msgpack.js";
import Cryptography from "./rns/cryptography.js";
import Destination from "./rns/destination.js";
import { channelComputeStamp } from "./rns/rfed_channel.js";

/** The version a node of the standard announces (§2). A device of the
 *  standard uses only such nodes (§11). */
export const VERSION = 3;
/** The app name of every RFed address. */
export const APP_NAME = "rfed";
/** A node's one RFed address, for links (§2). */
export const LINK_ASPECT = "link";

/** The request paths (§3.3). */
export const PATH = Object.freeze({
    HELLO: "/hello",
    CHANNEL_SUBSCRIBE: "/channel/subscribe",
    CHANNEL_UNSUBSCRIBE: "/channel/unsubscribe",
    CHANNEL_PUBLISH: "/channel/publish",
    CHANNEL_PULL: "/channel/pull",
    DISTRO_REGISTER: "/distro/register",
    DISTRO_UNREGISTER: "/distro/unregister",
    DISTRO_ANNOUNCE: "/distro/announce",
    DISTRO_PULL: "/distro/pull",
    DISTRO_SYNC: "/distro/sync",
    NOTIFY_REGISTER: "/notify/register",
    NOTIFY_UNREGISTER: "/notify/unregister",
    PROPAGATION_UPLOAD: "/propagation/upload",
    PROPAGATION_GET: "/propagation/get",
    FORGET: "/forget",
    /** Device to node: the node it names as the device's backup (§7.2). */
    BACKUP: "/backup",
    /** Node to device, on the device's link. */
    CHANNEL_DELIVERY: "/channel/delivery",
    /** Node to device, on the device's link. */
    LXMF_DELIVERY: "/lxmf/delivery",
});

/** The reasons the standard gives for a refusal, `[false, reason]` (§3.3). */
export const REASON = Object.freeze({
    NO_IDENTITY: "no_identity",
    NO_HELLO: "no_hello",
    INVALID: "invalid",
    FAILED: "failed",
    IS_DISTRO: "is_distro",
    NO_BACKUP: "no_backup",
    NOT_ALLOWED: "not_allowed",
    STAMP_INVALID: "stamp_invalid",
    TOO_LARGE: "too_large",
    BAD_SIGNATURE: "bad_signature",
    NOT_REGISTERED: "not_registered",
    TOO_MANY: "too_many",
});

// ── Not accepted ────────────────────────────────────────────────────────────

const refused = (reason) => ({ ok: false, kind: "refused", reason });
const unreadable = (what) => ({ ok: false, kind: "unreadable", reason: what });

/** No answer came; `why`, when given, says what the link reported. */
export function unanswered(why = null) {
    return { ok: false, kind: "unanswered", reason: "no answer", why };
}

/** Whether `read` is the node's refusal with `reason`. */
export function isRefused(read, reason) {
    return read?.ok === false && read.kind === "refused" && read.reason === reason;
}

/** How a reading that is not an acceptance reads in a log line. */
export function describe(read) {
    if (read?.ok) return "accepted";
    if (read?.kind === "refused") return `refused: ${read.reason}`;
    if (read?.kind === "unreadable") return `unreadable answer: ${read.reason}`;
    return read?.why ? `no answer (${read.why})` : "no answer";
}

// ── Values ──────────────────────────────────────────────────────────────────

const isBin = (v) => v instanceof Uint8Array;

/** A 16-byte address as lowercase hex, or null. */
const asAddress = (v) => (isBin(v) && v.length === 16 ? Buffer.from(v).toString("hex") : null);

/** A uint as a number, or undefined. */
function asUint(v) {
    if (typeof v === "bigint") return v >= 0n && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : undefined;
    return Number.isSafeInteger(v) && v >= 0 ? v : undefined;
}

const asBool = (v) => (typeof v === "boolean" ? v : undefined);

/** Exactly one msgpack value from `bytes`, or undefined when they are not
 *  one (truncated, or with bytes after it). */
export function decode(bytes) {
    try {
        return MsgPack.unpack(Buffer.from(bytes));
    } catch {
        return undefined;
    }
}

/** `x`, 16 bytes or 32 hex, as the Buffer of an address. */
function address(x) {
    return fixed(x, 16, "an address");
}

function fixed(x, length, what = `${length} bytes`) {
    const bytes = typeof x === "string" ? Buffer.from(x, "hex") : (isBin(x) ? Buffer.from(x) : null);
    if (!bytes || bytes.length !== length || (typeof x === "string" && x.length !== length * 2)) {
        throw new TypeError(`${what} of ${length} bytes wanted`);
    }
    return bytes;
}

const bin = (bytes) => {
    if (!isBin(bytes)) throw new TypeError("bytes wanted");
    return Buffer.from(bytes);
};

const pack = (value) => MsgPack.pack(value);

// ── §2 The node ─────────────────────────────────────────────────────────────

/** The `rfed.link` address (hex) of the node whose identity hash is
 *  `nodeIdentityHash` (16 bytes or hex): the web keeps a node by its
 *  identity hash. */
export function linkAddress(nodeIdentityHash) {
    return Destination.hash({ hash: fixed(nodeIdentityHash, 16, "an identity hash") }, APP_NAME, LINK_ASPECT).toString("hex");
}

/** The `lxmf.propagation` address (hex) of that node (§8). */
export function propagationAddress(nodeIdentityHash) {
    return Destination.hash({ hash: fixed(nodeIdentityHash, 16, "an identity hash") }, "lxmf", "propagation").toString("hex");
}

/**
 * What a node's `rfed.link` announce says (§2): its app_data,
 * `[bin name, uint | nil cost, uint version, bool backup]`, read as
 * `{ name, cost, version, backup }`: `cost` null when the node asks none,
 * `backup` false at a node of another version. Old-version nodes announce
 * `[name, cost, version, LXMF cost, LXMF limit]` with the version in the
 * same place, so one look tells the two apart; such an announce is read for
 * its name, cost and version, and is not usable (nodeUsable). null when the
 * version cannot be read, or when an announce that says 3 is not the
 * standard's form.
 */
export function readNodeAnnounce(appData) {
    if (!isBin(appData)) return null;
    const items = decode(appData);
    if (!Array.isArray(items) || items.length < 3) return null;
    const version = asUint(items[2]);
    if (version === undefined) return null;
    let name;
    if (isBin(items[0])) name = Buffer.from(items[0]).toString("utf8");
    else if (typeof items[0] === "string") name = items[0];
    else if (items[0] === null) name = "";
    else return null;
    let cost = null;
    if (items[1] !== null) {
        cost = asUint(items[1]);
        if (cost === undefined || cost > 0xffffffff) return null;
    }
    let backup = false;
    if (version === VERSION) {
        if (items.length !== 4 || !isBin(items[0])) return null;
        backup = asBool(items[3]);
        if (backup === undefined) return null;
    }
    return { name, cost, version, backup };
}

/** Whether a device of the standard may use the node (§2, §11). */
export function nodeUsable(announce) {
    return announce?.version === VERSION;
}

/**
 * What a node's `lxmf.propagation` announce says of LXMF's terms (LXMF
 * 1.1.1): `[legacy, timebase, state, per-transfer limit in kB, per-sync
 * limit, [cost, flexibility, peering cost], metadata]`, read as
 * `{ cost, flexibility, limit }`, `limit` in bytes (the announce gives
 * kilobytes of 1,000 bytes), null when it gives none. null when it is not
 * that form.
 */
export function readPropagationTerms(appData) {
    if (!isBin(appData)) return null;
    const items = decode(appData);
    if (!Array.isArray(items) || items.length < 6 || !Array.isArray(items[5])) return null;
    const costs = items[5];
    const cost = asUint(costs[0]);
    if (cost === undefined || cost > 0xffffffff) return null;
    let flexibility = 0;
    if (costs.length > 1) {
        flexibility = asUint(costs[1]);
        if (flexibility === undefined || flexibility > 0xffffffff) return null;
    }
    let limit = null;
    const kb = items[3];
    if (kb === undefined) return null;
    if (kb !== null) {
        const n = typeof kb === "bigint" ? Number(kb) : kb;
        if (typeof n !== "number" || !Number.isFinite(n) || n < 0) return null;
        limit = Math.trunc(n * 1000);
    }
    return { cost, flexibility, limit };
}

/** The worth a stamp needs at the node: the cost less the flexibility, as
 *  for a message a device uploads (§5.5, §8). */
export function propagationAsks(terms) {
    return Math.max(0, terms.cost - terms.flexibility);
}

// ── §3.3 The data of each request ───────────────────────────────────────────

/** `/hello` (§3.2): `[active, since]`. `since` only with the hello that
 *  activates a backup registration (§7.3), null at any other. */
export function hello(active, since = null) {
    if (since !== null && !(Number.isSafeInteger(since) && since >= 0 && since <= 0xffffffff)) {
        throw new TypeError("since: a number of seconds wanted");
    }
    return pack([!!active, since]);
}

/** `/channel/subscribe` (§4.1): `[channel, wake]`. `wake`: wake me for a
 *  post I could not be given live. */
export function channelSubscribe(channel, wake) {
    return pack([address(channel), !!wake]);
}

/** `/channel/unsubscribe` (§4.1): the channel. */
export function channelUnsubscribe(channel) {
    return pack(address(channel));
}

/** `/channel/publish` (§4.2): `[channel, post, stamp or nil]`. */
export function channelPublish(channel, post, stamp = null) {
    return pack([address(channel), bin(post), stamp === null ? null : fixed(stamp, 32, "a stamp")]);
}

/** `/channel/pull` (§4.4): the channel. */
export function channelPull(channel) {
    return pack(address(channel));
}

/** `/distro/register` (§5.1): `[Distro public key, signature]`, the
 *  signature being the Distro identity's over the caller's own 64-byte
 *  public key (distroRegistrationSignature). */
export function distroRegister(distroPublicKey, signature) {
    return pack([fixed(distroPublicKey, 64, "a public key"), fixed(signature, 64, "a signature")]);
}

/** `/distro/unregister` (§5.1): the Distro Address. */
export function distroUnregister(distroAddress) {
    return pack(address(distroAddress));
}

/** `/distro/announce` (§5.2): `[announce, ratchet]`, the announce being the
 *  data of a Reticulum announce of the Distro Address (distroAnnounceData). */
export function distroAnnounce(announce, ratchet) {
    return pack([bin(announce), !!ratchet]);
}

/** `/distro/pull` (§5.4), `/forget` (§3.6) and `/backup` (§7.2): `nil`. */
export function nothing() {
    return pack(null);
}

/** `/distro/sync` (§5.5): one `bin`, the marked message with its stamp
 *  (distroSyncMessage). */
export function distroSync(markedMessageAndStamp) {
    return pack(bin(markedMessageAndStamp));
}

/** `/notify/register` (§6.2): `[alias public key, bridge or nil]`. */
export function notifyRegister(aliasPublicKey, bridge = null) {
    return pack([fixed(aliasPublicKey, 64, "a public key"), bridge === null ? null : address(bridge)]);
}

/** `/notify/unregister` (§6.2): `[wake address, bridge or nil]`. */
export function notifyUnregister(wakeAddress, bridge = null) {
    return pack([address(wakeAddress), bridge === null ? null : address(bridge)]);
}

// ── §3.3 The answers ────────────────────────────────────────────────────────

/** What follows `true` in an accepted answer, as { ok: true, rest }. */
function accepted(value) {
    if (value === undefined) return unreadable("not one msgpack value");
    if (!Array.isArray(value)) return unreadable("not an array");
    if (value[0] === true) return { ok: true, rest: value.slice(1) };
    if (value[0] === false) return typeof value[1] === "string" ? refused(value[1]) : unreadable("a refusal with no reason");
    return unreadable("does not start with a bool");
}

/** An answer that is `[true]` when accepted: every request but the hello,
 *  the pulls and `/propagation/get`. { ok: true } or not accepted. */
export function readAccepted(value) {
    const read = accepted(value);
    return read.ok ? { ok: true } : read;
}

/** The answer to `/backup` (§7.2): `[true, node]`, `node` the link address
 *  of the node the answering node names as this device's backup, or nil
 *  when it has none to name. { ok: true, link: hex | null } or not
 *  accepted. */
export function readBackup(value) {
    const read = accepted(value);
    if (!read.ok) return read;
    if (read.rest.length < 1) return unreadable("no node");
    if (read.rest[0] === null || read.rest[0] === undefined) return { ok: true, link: null };
    const link = asAddress(read.rest[0]);
    return link === null ? unreadable("not a link address") : { ok: true, link };
}

/** `[[address, second], ...]` with each second read by `second` (undefined
 *  when it cannot be), or null when any pair is not that form. */
function pairs(list, second) {
    if (!Array.isArray(list)) return null;
    const out = [];
    for (const pair of list) {
        if (!Array.isArray(pair) || pair.length !== 2) return null;
        const first = asAddress(pair[0]);
        const other = second(pair[1]);
        if (first === null || other === undefined) return null;
        out.push([first, other]);
    }
    return out;
}

/**
 * The hello's answer (§3.2), by position: `[true, channels, distros,
 * relays, waiting, lxmf held, vip cost]`, read as { ok: true, channels:
 * [[hex, wake]], distros: [[hex, holdsAnnounce]], relays: [[wake hex,
 * bridge hex | null]], waiting: [[hex, count]], lxmfHeld, vipCost (null:
 * the announced cost applies; 0: no stamp asked) }, or a refusal
 * (`no_identity`, `is_distro`, `no_backup`, `invalid`).
 */
export function readHello(value) {
    const read = accepted(value);
    if (!read.ok) return read;
    const wrong = unreadable("not the hello's answer");
    const items = read.rest;
    if (items.length < 6) return wrong;
    const channels = pairs(items[0], asBool);
    const distros = pairs(items[1], asBool);
    const relays = pairs(items[2], (v) => (v === null ? null : (asAddress(v) ?? undefined)));
    const waiting = pairs(items[3], asUint);
    const lxmfHeld = asUint(items[4]);
    if (!channels || !distros || !relays || !waiting || lxmfHeld === undefined) return wrong;
    let vipCost = null;
    if (items[5] !== null) {
        vipCost = asUint(items[5]);
        if (vipCost === undefined || vipCost > 0xffffffff) return wrong;
    }
    return { ok: true, channels, distros, relays, waiting, lxmfHeld, vipCost };
}

/** How many items the hello's answer says wait under `hex`. */
export function waitingUnder(answer, hex) {
    const h = String(hex).toLowerCase();
    return answer.waiting.filter(([w]) => w === h).reduce((n, [, count]) => n + count, 0);
}

/**
 * A page of a pull (§3.5): `[true, [item, ...], more]`, read as { ok: true,
 * items: [Buffer], more }: posts for `/channel/pull`; for `/distro/pull`,
 * messages each starting with its Distro Address. Or not accepted.
 */
export function readPage(value) {
    const read = accepted(value);
    if (!read.ok) return read;
    const wrong = unreadable("not a page");
    const [list, more] = read.rest;
    if (!Array.isArray(list) || typeof more !== "boolean") return wrong;
    if (!list.every(isBin)) return wrong;
    return { ok: true, items: list.map((item) => Buffer.from(item)), more };
}

// ── §3.4 Pushes on the link ─────────────────────────────────────────────────

const PUSH_PATHS = [PATH.CHANNEL_DELIVERY, PATH.LXMF_DELIVERY];

/** The path of a push, from the path hash a request carries (RNS/Link.py
 *  request() sends truncated_hash(path), not the path); null for any path
 *  that is not one of the two pushes a node sends a device. The two paths
 *  are hashed at each call, never at load: in a browser, Cryptography's hash
 *  (lib/shims/crypto.js) needs the global Buffer, which app.js sets only once
 *  every import has run. Hashed at load, they stopped the page from booting
 *  ("Buffer is not defined"); under Node a global Buffer is always there, so
 *  npm test cannot see it. */
export function pushPath(pathHash) {
    if (!isBin(pathHash)) return null;
    const hex = Buffer.from(pathHash).toString("hex");
    return PUSH_PATHS.find((p) => Cryptography.truncatedHash(Buffer.from(p, "utf8")).toString("hex") === hex) ?? null;
}

/** A `/channel/delivery` push: `[channel, post]`, read as { channel: Buffer
 *  of 16, post: Buffer }, or null. */
export function readChannelDelivery(data) {
    if (!Array.isArray(data) || data.length !== 2) return null;
    const [channel, post] = data;
    if (asAddress(channel) === null || !isBin(post)) return null;
    return { channel: Buffer.from(channel), post: Buffer.from(post) };
}

/** A `/lxmf/delivery` push: one LXMF message as a `bin`, for the Device
 *  Address or for a Distro the device is registered under, starting with
 *  the address it is for. The message, or null when it is not a `bin` or
 *  too short to start with an address. */
export function readLxmfDelivery(data) {
    return isBin(data) && data.length > 16 ? Buffer.from(data) : null;
}

/** Whether a push's data has the form the standard gives it (§3.3): the two
 *  pushes a node sends a device, and no other. */
export function pushIsReadable(path, data) {
    if (path === PATH.CHANNEL_DELIVERY) return readChannelDelivery(data) !== null;
    if (path === PATH.LXMF_DELIVERY) return readLxmfDelivery(data) !== null;
    return false;
}

/** The device's answer to a push, as the value the link packs in its
 *  response: `[true]` when it now holds the item, the proof of delivery;
 *  `[false, "failed"]` when it could not keep it (§3.4). */
export function pushAnswer(kept) {
    return kept ? [true] : [false, REASON.FAILED];
}

/** The answer to a push whose data is not the standard's form, which the
 *  app is not handed (§3.4). */
export const PUSH_INVALID = Object.freeze([false, REASON.INVALID]);

/**
 * How a device of the standard answers a push on `path` with `data`:
 * `[false, "invalid"]` when the data is not the standard's form, and `keep`
 * is not asked; otherwise `[true]` when `keep(path, data)` says it kept the
 * item and `[false, "failed"]` when it did not. `keep` may answer with a
 * promise (the item is kept once an older key was tried): the answer is
 * then a promise too, and a `keep` that rejects did not keep it.
 */
export function answerPush(path, data, keep) {
    if (!pushIsReadable(path, data)) return PUSH_INVALID;
    const kept = keep(path, data);
    if (kept && typeof kept.then === "function") {
        return Promise.resolve(kept).then((k) => pushAnswer(k === true), () => pushAnswer(false));
    }
    return pushAnswer(kept === true);
}

// ── §4.2 A post's hash, id and stamp ────────────────────────────────────────

/** The rounds of a post's workblock (§4.2). */
export const POST_EXPAND_ROUNDS = 16;

/** SHA-256 of `channel | post`: what a post's stamp is made over, what a
 *  wake for the post names (§6.3), and what a device knows the post by
 *  (§3.4). */
export function postHash(channel, post) {
    return Cryptography.fullHash(Buffer.concat([address(channel), bin(post)]));
}

/** The post's id: the first 16 bytes of its hash, the same at every node. */
export function postId(channel, post) {
    return postHash(channel, post).subarray(0, 16);
}

/**
 * The stamp of a post at `cost` (§4.2), made with LXMF's stamper as it is
 * (lib/rns: LXStamper's workblock over SHA-256(channel | post) with 16
 * rounds). Resolves to null when the cost is 0 or none, so the post goes
 * with `nil`, and rejects when the stamper made none. The search takes time
 * that grows with the cost; it yields as it goes.
 */
export async function postStamp(channel, post, cost) {
    if (!cost) return null;
    const stamp = await channelComputeStamp(Buffer.concat([address(channel), bin(post)]), cost);
    if (!stamp) throw new Error(`the stamper made no stamp at cost ${cost}`);
    if (stamp.length !== 32) throw new Error(`the stamper made a stamp of ${stamp.length} bytes`);
    return Buffer.from(stamp);
}

// ── §3.2 What a device sends after the hello ────────────────────────────────

const pairKey = ([a, b]) => `${a}|${b}`;

/**
 * What a device sends after a hello (§3.2): only the differences between
 * `own`, its own registrations at the node from its own stores
 * ({ channels: [[hex, wake]], distros: [hex], relays: [[wake hex, bridge
 * hex | null]] }), and `answer`, the hello's (readHello), then the pulls of
 * what waits. Returns { subscribe: [[hex, wake]] (a subscription the node
 * has lost, or whose wake flag differs), unsubscribe: [hex] (one the device
 * no longer wants), registerDistros: [hex] (a Distro the node has lost: the
 * device signs each with the Distro's key, then hands in its announce),
 * unregisterDistros: [hex], announceDistros: [hex] (registered here, and
 * the node holds no announce), registerRelays, unregisterRelays,
 * pullChannels: [hex] (posts wait under a channel the device wants),
 * pullDistros (messages wait under a Distro the device wants), fetchLxmf
 * (messages are held for the Device Address) }. What waits under a hash the
 * device does not want is not pulled: it waits out its 7 days at the node
 * (§3.5).
 */
export function afterHello(own, answer) {
    const lower = (h) => String(h).toLowerCase();
    const ownChannels = (own.channels ?? []).map(([c, w]) => [lower(c), !!w]);
    const ownDistros = (own.distros ?? []).map(lower);
    const ownRelays = (own.relays ?? []).map(([w, b]) => [lower(w), b === null || b === undefined ? null : lower(b)]);
    const listedChannels = new Set(answer.channels.map(pairKey));
    const after = {
        subscribe: [], unsubscribe: [],
        registerDistros: [], unregisterDistros: [], announceDistros: [],
        registerRelays: [], unregisterRelays: [],
        pullChannels: [], pullDistros: false, fetchLxmf: false,
    };
    for (const pair of ownChannels) {
        if (!listedChannels.has(pairKey(pair))) after.subscribe.push(pair);
    }
    for (const [channel] of answer.channels) {
        if (!ownChannels.some(([c]) => c === channel)) after.unsubscribe.push(channel);
    }
    for (const distro of ownDistros) {
        const listed = answer.distros.find(([d]) => d === distro);
        if (!listed) {
            after.registerDistros.push(distro);
            after.announceDistros.push(distro);
        } else if (listed[1] === false) {
            after.announceDistros.push(distro);
        }
    }
    for (const [distro] of answer.distros) {
        if (!ownDistros.includes(distro)) after.unregisterDistros.push(distro);
    }
    const listedRelays = new Set(answer.relays.map(pairKey));
    const ownRelayKeys = new Set(ownRelays.map(pairKey));
    for (const relay of ownRelays) {
        if (!listedRelays.has(pairKey(relay))) after.registerRelays.push(relay);
    }
    for (const relay of answer.relays) {
        if (!ownRelayKeys.has(pairKey(relay))) after.unregisterRelays.push(relay);
    }
    for (const [hash, count] of answer.waiting) {
        if (count === 0) continue;
        if (ownChannels.some(([c]) => c === hash)) {
            if (!after.pullChannels.includes(hash)) after.pullChannels.push(hash);
        } else if (ownDistros.includes(hash)) {
            after.pullDistros = true;
        }
    }
    after.fetchLxmf = answer.lxmfHeld > 0;
    return after;
}

/** What a device sends after a hello, in one log line. */
export function afterHelloSummary(after) {
    return `subscribe ${after.subscribe.length}, unsubscribe ${after.unsubscribe.length}, `
        + `Distro register ${after.registerDistros.length}/unregister ${after.unregisterDistros.length}/announce ${after.announceDistros.length}, `
        + `relays +${after.registerRelays.length}/-${after.unregisterRelays.length}, `
        + `pull ${after.pullChannels.length} channel(s)${after.pullDistros ? ", the Distros" : ""}${after.fetchLxmf ? ", LXMF" : ""}`;
}

// ── §5 Distros ──────────────────────────────────────────────────────────────

/** A Distro Address (hex): the `lxmf.delivery` address of the Distro
 *  identity. */
export function distroAddress(distroIdentityHash) {
    return Destination.hash({ hash: fixed(distroIdentityHash, 16, "an identity hash") }, "lxmf", "delivery").toString("hex");
}

/** The signature `/distro/register` carries (§5.1): the Distro identity's
 *  over the device's own 64-byte public key. */
export function distroRegistrationSignature(distroIdentity, devicePublicKey) {
    const signature = Buffer.from(distroIdentity.sign(fixed(devicePublicKey, 64, "a public key")));
    if (signature.length !== 64) throw new Error(`a signature of ${signature.length} bytes`);
    return signature;
}

/** The first 10 bytes of SHA-256("lxmf.delivery"): the name hash of every
 *  `lxmf.delivery` address, which a Distro's announce must carry (§5.2). */
export function lxmfDeliveryNameHash() {
    return Cryptography.fullHash(Buffer.from("lxmf.delivery", "utf8")).subarray(0, 10);
}

/**
 * The data of a Reticulum announce of the Distro Address, made and signed
 * with the Distro identity as Reticulum makes an announce (§5.2):
 *
 *     public key (64) | name hash (10) | random hash (10) | ratchet (32, when given) | signature (64) | app_data
 *
 * The random hash is 5 random bytes and the time in whole seconds, 5 bytes
 * big-endian, as Reticulum writes it: the network takes an announce in as
 * new only when that time is later than its last one's. The signature
 * covers the Distro Address, then everything before it, then the app_data.
 * What the app_data says is between clients. Hand it in with
 * `/distro/announce` (distroAnnounce, with `ratchet` true when one is
 * given). `nowMs` and `random` (5 bytes) are seams for tests.
 */
export function distroAnnounceData(distroIdentity, { ratchet = null, appData = null, nowMs = Date.now(), random = null } = {}) {
    const publicKey = Buffer.from(distroIdentity.getPublicKey());
    if (publicKey.length !== 64) throw new Error("the Distro identity has no public key");
    if (!distroIdentity.hash) throw new Error("the Distro identity has no hash");
    const distro = Buffer.from(distroAddress(distroIdentity.hash), "hex");
    const time = Buffer.alloc(5);
    time.writeUIntBE(Math.floor(nowMs / 1000), 0, 5);
    const randomHash = Buffer.concat([random === null ? Cryptography.getRandomHash().subarray(0, 5) : fixed(random, 5, "random bytes"), time]);
    const ratchetBytes = ratchet === null ? Buffer.alloc(0) : fixed(ratchet, 32, "a ratchet");
    const appDataBytes = appData === null ? Buffer.alloc(0) : bin(appData);
    const head = Buffer.concat([publicKey, lxmfDeliveryNameHash(), randomHash, ratchetBytes]);
    const signature = Buffer.from(distroIdentity.sign(Buffer.concat([distro, head, appDataBytes])));
    return Buffer.concat([head, signature, appDataBytes]);
}

/** The Distro Address (hex) a message for a Distro starts with: the first
 *  16 bytes of what `/distro/pull` and `/lxmf/delivery` hand over (§5.4),
 *  and the rest, as [hex, Buffer]; null when it is no longer than that. */
export function splitDistroMessage(message) {
    if (!isBin(message) || message.length <= 16) return null;
    const bytes = Buffer.from(message);
    return [bytes.subarray(0, 16).toString("hex"), bytes.subarray(16)];
}

/** LXMF's transient id of a message as LXMF would upload it, with no stamp
 *  and no mark: SHA-256 of it. A wake for the message names it (§6.3). */
export function transientId(message) {
    return Cryptography.fullHash(bin(message));
}

/** The 16 ASCII bytes in front of a Distro Sync message (§5.5). */
export const SYNC_MARK = Buffer.from("rfed.distro.sync", "ascii");

/**
 * The data of `/distro/sync`, before it is packed (distroSync): the mark,
 * the message for the Distro as LXMF would upload it (its Distro Address,
 * then the part encrypted to the Distro), and LXMF's propagation stamp over
 * mark and message, worth `cost` or more: propagationAsks of the node's
 * `lxmf.propagation` terms. `stamper(material, cost)` makes that stamp with
 * LXMF's stamper as it is (the propagation stamp's workblock, over
 * SHA-256(mark | message)), resolving to 32 bytes or null; its search takes
 * time that grows with the cost. Rejects when the message does not start
 * with an address followed by more, or the stamper made no stamp.
 */
export async function distroSyncMessage(message, cost, stamper) {
    if (!isBin(message) || message.length <= 16) {
        throw new Error("a message for a Distro starts with its 16-byte address");
    }
    const marked = Buffer.concat([SYNC_MARK, Buffer.from(message)]);
    const stamp = await stamper(marked, cost);
    if (!stamp) throw new Error("the stamper made no stamp");
    if (stamp.length !== 32) throw new Error(`the stamper made a stamp of ${stamp.length} bytes`);
    return Buffer.concat([marked, Buffer.from(stamp)]);
}
