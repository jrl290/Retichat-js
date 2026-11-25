/**
 * A live push of this device's own propagated message on rfed.link is taken
 * once, as a /get result is, and the /get never fetches or stores it again.
 *
 * RFed.md §3.4, §8: once the node has accepted the hello on the device's
 * rfed.link, it is the device's link at the node, and the node pushes on
 * it each LXMF message it holds for the Device Address as it stores it: a
 * `/lxmf/delivery` request whose data is one `bin`, `dest(16) | encrypted`.
 * Nothing binds it (version 3 has no /propagation/stream/open). The
 * device's answer is the node's proof of delivery, so it says what
 * happened: `[true]` when the device holds the message, `[false,
 * "failed"]` when it could not keep it, sent once any older ratchet was
 * tried; `[false, "invalid"]` for data not in the standard's form, which is
 * not handed on. Until 2026-10-01 every such push went to _handleDistroBlob,
 * which refused anything not addressed to the distro: on round 3 staging
 * every propagated message to the web (photos up to ~921 KB, ~27 s each)
 * crossed the relay twice, the refused push and then the /get, and was
 * delivered only when something triggered a /get.
 *
 * Now (app.js _onRfedLinkPush → _onPropagatedPush → _ingestPropagatedBlob,
 * as Android's and iOS's hand such a push to LXMF-rust
 * ingest_propagated_lxmf, the path a /get result takes): decrypted with the
 * device identity, the privacy filter as on /get, the router. The message
 * stays in LXMF's store at the node whatever the answer (§8), so its
 * transient id is recorded (PropagatedHeld, LXMF's
 * locally_delivered_transient_ids) and the next /get puts it in its haves
 * without downloading it (LXMRouter.py message_list_response).
 *
 * The shipped methods cut out of app.js (test_app_source.mjs), the real
 * LXMRouter, LXMessage, MsgStore, LxmfSeen and message handler, real
 * identities and encryption, and a real request over two in-process Links
 * (test_link_pair.mjs): rfed is one end, the page the other.
 *
 * Run: node --test propagated_push.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import MsgPack from "./lib/rns/msgpack.js";
import Cryptography from "./lib/rns/cryptography.js";
import Identity from "./lib/rns/identity.js";
import Destination from "./lib/rns/destination.js";
import LXMessage from "./lib/rns/lxmf/lxmf_message.js";
import LXMF from "./lib/rns/lxmf/lxmf.js";
import LXMRouter from "./lib/rns/lxmf/lxmf_router.js";
import Link from "./lib/rns/link.js";
import EventEmitter from "./lib/rns/utils/events.js";
import * as DN from "./lib/display_name.js";
import { sentTimeMs } from "./lib/day_markers.js";
import * as Rfed from "./lib/rfed.js";
import { linkPair, settle, within } from "./test_link_pair.mjs";
import { app, build, install, installPropagated, memoryStorage, messageHandler, propagatedHeld } from "./test_app_source.mjs";

const hex = (b) => Buffer.from(b).toString("hex");
const lxmfHash = (identity) => Destination.hash(identity, "lxmf", "delivery");
const Harness = { recordInbound() {}, event() {}, error() {} };
/** The device's answers to a push (RFed.md §3.4). */
const HELD = [true];
const NOT_KEPT = [false, "failed"];
const INVALID = [false, "invalid"];

let clock = 1_790_000_000;
/** The full packing (destination | source | signature | payload), signed by `from`. */
function lxm(from, toHash, content) {
    const m = new LXMessage();
    m.timestamp = (clock += 1);
    m.sourceHash = lxmfHash(from);
    m.destinationHash = Buffer.from(toHash);
    m.title = "";
    m.content = content;
    m.fields = new Map();
    return m.pack(from, false);
}

/** What a propagation node stores, returns on /get and pushes: destination | encrypted(rest). */
const stored = (encryptTo, packed) => Buffer.concat([packed.subarray(0, 16), encryptTo.encrypt(packed.subarray(16))]);
/** Its transient id, the SHA-256 of those bytes (LXMF validate_pn_stamp; rfed lists it on /get). */
const tidOf = (blob) => hex(Cryptography.fullHash(blob));

/**
 * A page holding identity `me` over `storage` (a reload is a second page on
 * the same storage), with the propagation node (`node`) behind its /get and
 * rfed at the far end of its rfed.link. `filter` is the router's privacy
 * filter (none: everything passes); `distro` an identity the page holds as
 * its distro.
 */
function page({ me = Identity.create(), storage = memoryStorage(), node = propagationNode(), filter = null, distro = null } = {}) {
    const logs = [];
    const log = { log: (...a) => logs.push(a.join(" ")), warn: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")) };
    const MsgStore = build("MsgStore", { sGet: storage.sGet, sSet: storage.sSet, Harness, Date });
    const LxmfSeen = build("LxmfSeen", { sGet: storage.sGet, sSet: storage.sSet });
    LxmfSeen.init();
    const contacts = new Map();
    const ContactStore = {
        known: (h) => contacts.has(h), keep: (h) => { if (!contacts.has(h)) contacts.set(h, { destHash: h, hidden: true }); return contacts.get(h); },
        get: (h) => contacts.get(h) ?? null, touch() {}, setReachable() {}, _save() {},
        acceptMessageName() { return false; },
    };
    const destination = new EventEmitter();
    destination.hash = lxmfHash(me);
    const router = new LXMRouter({ registerDestination: () => destination }, me, { filter });
    const emitted = [];
    router.on("message", (m) => emitted.push(m.content));
    const self = { _onMsg: [], _pendingTickets: new Map(), _lxmfRouter: router, _handleDistroIdentityTransfer() {}, _handleGroupMessage() {} };
    router.on("message", messageHandler({
        Buffer, LxmfSeen, Harness, console: log, RnsClient: { ownHash: hex(destination.hash) },
        LXMF, LXMessage, ContactStore, MsgStore, decodeDisplayName: DN.decodePayload, sentTimeMs,
    })(self));

    // /get over the propagation link: list, download one at a time, purge.
    self._propLink = { status: Link.ACTIVE, sendRequest: (path, data) => data };
    self._waitForResponse = (link, request) => node.answer(request);
    let decrypts = 0;
    let parses = 0;
    // the delivery destination decrypts (LXMRouter.decryptPropagated)
    destination.decryptSoon = (b) => { decrypts++; return me.decrypt(b); };
    const counted = new Proxy(LXMessage, { get: (t, k) => (k === "unpackFromBytes" ? (...a) => { parses++; return LXMessage.unpackFromBytes(...a); } : t[k]) });
    installPropagated(self, { Link, Buffer, LXMessage: counted, MsgPack, console: log, PropagatedHeld: propagatedHeld(storage) });

    // rfed.link, as _ensureRfedLink wires it: rfed is `a`, this page `b`.
    const distroBlobs = [];
    self._handleDistroBlob = (hash, blob) => {
        assert.equal(hex(hash), hex(Buffer.from(blob).subarray(0, 16)), "under the Distro Address it starts with");
        distroBlobs.push(hex(blob));
        return true;
    };
    self._handleChannelPacket = () => assert.fail("no /channel/delivery here");
    const DistroManager = distro ? { has: true, lxmfDeliveryHash: hex(lxmfHash(distro)) } : { has: false };
    install(self, { Rfed, DistroManager, Harness, Buffer, console: log }, ["_onRfedLinkPush(link, requestId, pathHash, data)"]);
    const { a: rfed, b } = linkPair();
    b.on("request", ({ requestId, path, data }) => self._onRfedLinkPush(b, requestId, path, data));

    return {
        me, self, node, logs, emitted, distroBlobs, myHash: destination.hash,
        decrypts: () => decrypts, parses: () => parses,
        /** rfed pushes `blob` as `/lxmf/delivery bin` and resolves with the page's answer. */
        push: (blob) => within(rfed.responseFor(rfed.sendRequest("/lxmf/delivery", blob)), 60_000, "the push's answer"),
        /** rfed sends `data` on `path` (a push's form or not) and resolves with the page's answer. */
        send: (path, data) => within(rfed.responseFor(rfed.sendRequest(path, data)), 60_000, "the answer"),
        fetch: async () => { await self._fetchPropagatedMessages(); await settle(); },
        inbox: (from) => MsgStore.get(hex(lxmfHash(from))).filter((m) => m.dir === "in").map((m) => m.content),
    };
}

/** The node's messagestore, by transient id, and what /get asked of it. */
function propagationNode() {
    const node = {
        store: new Map(), downloads: [], purged: [], onDownload: null,
        hold(blob) { node.store.set(tidOf(blob), blob); return tidOf(blob); },
        async answer([wants, haves]) {
            if (haves) {
                for (const id of haves) { node.purged.push(hex(id)); node.store.delete(hex(id)); }
                return true;
            }
            if (wants) {
                const id = hex(wants[0]);
                node.downloads.push(id);
                const blob = node.store.get(id);
                await node.onDownload?.(id);
                return blob ? [blob] : [];
            }
            return [...node.store.keys()].map((k) => Buffer.from(k, "hex"));
        },
    };
    return node;
}

test("a live push of this device's own message is stored once and answered true; the next /get purges it without downloading it", async () => {
    const p = page();
    const sender = Identity.create();
    const content = "a photo's worth of text ".repeat(1_250);     // 30 KB: a request Resource on rfed.link
    const blob = stored(p.me, lxm(sender, p.myHash, content));
    assert.ok(blob.length > Link.MDU * 50);
    const tid = p.node.hold(blob);                                 // rfed stores it, then pushes it

    assert.deepEqual(await p.push(blob), HELD, "the node is told the page holds it: its proof of delivery");
    await settle();
    assert.deepEqual(p.inbox(sender), [content], "stored, once");

    await p.fetch();
    assert.deepEqual(p.node.downloads, [], "never fetched again");
    assert.deepEqual(p.node.purged, [tid], "but purged from the node, which listed it");
    assert.deepEqual(p.inbox(sender), [content], "and not stored again");
    assert.deepEqual(p.emitted, [content], "the router saw it once");
    assert.ok(p.logs.some((l) => l.includes("[1/4] 1 already held here (received live, or by an earlier fetch): purged without downloading")));

    await p.fetch();
    assert.ok(p.logs.some((l) => l.includes("[1/4] No pending messages")), "nothing left on the node");
});

test("a message taken live is still held after a reload: the /get after it purges it without downloading it", async () => {
    const storage = memoryStorage();
    const me = Identity.create();
    const node = propagationNode();
    const sender = Identity.create();
    const before = page({ me, storage, node });
    const blob = stored(me, lxm(sender, before.myHash, "taken live, then the tab reloaded"));
    const tid = node.hold(blob);
    assert.deepEqual(await before.push(blob), HELD);
    await settle();

    const after = page({ me, storage, node });
    await after.fetch();
    assert.deepEqual(node.downloads, []);
    assert.deepEqual(node.purged, [tid]);
    assert.deepEqual(after.inbox(sender), ["taken live, then the tab reloaded"], "one record, kept over the reload");
});

test("a push that lands while /get downloads the same message: the copy /get returns is purged and not read", async () => {
    const p = page();
    const sender = Identity.create();
    const blob = stored(p.me, lxm(sender, p.myHash, "both at once"));
    const tid = p.node.hold(blob);
    const answers = [];
    p.node.onDownload = async (id) => { if (id === tid) answers.push(await p.push(blob)); };

    await p.fetch();
    assert.deepEqual(answers, [HELD]);
    assert.deepEqual(p.node.downloads, [tid], "it was on its way when the push landed");
    assert.deepEqual(p.node.purged, [tid]);
    assert.deepEqual(p.emitted, ["both at once"], "the returned copy never reached the router");
    assert.equal(p.parses(), 1, "nor was it parsed");
    assert.deepEqual(p.inbox(sender), ["both at once"]);
    assert.ok(p.logs.some((l) => l.includes("arrived live while it downloaded: this copy is ignored, purged")));
});

test("a push that lands between the listing and that message's download is not downloaded", async () => {
    const p = page();
    const sender = Identity.create();
    const first = stored(p.me, lxm(sender, p.myHash, "first, by /get"));
    const second = stored(p.me, lxm(sender, p.myHash, "second, live"));
    const t1 = p.node.hold(first);
    const t2 = p.node.hold(second);
    p.node.onDownload = async (id) => { if (id === t1) assert.deepEqual(await p.push(second), HELD); };

    await p.fetch();
    assert.deepEqual(p.node.downloads, [t1], "only the one not yet held");
    assert.deepEqual(p.node.purged.sort(), [t1, t2].sort(), "both purged");
    assert.deepEqual(p.inbox(sender).sort(), ["first, by /get", "second, live"].sort());
    assert.ok(p.logs.some((l) => l.includes(`${t2.slice(0, 8)} arrived live meanwhile: not downloaded, purged`)));
});

test("a message /get took first: its push is answered true and not read again", async () => {
    const p = page();
    const sender = Identity.create();
    const blob = stored(p.me, lxm(sender, p.myHash, "fetched first"));
    p.node.hold(blob);
    await p.fetch();
    const decrypts = p.decrypts();

    assert.deepEqual(await p.push(blob), HELD, "already held");
    await settle();
    assert.equal(p.decrypts(), decrypts, "not decrypted again");
    assert.deepEqual(p.inbox(sender), ["fetched first"]);
    assert.deepEqual(p.emitted, ["fetched first"]);
});

test("the privacy filter on a push, as on /get: a stranger's is dropped after the decrypt, unparsed and unstored, answered as taken, and purged by the next /get without a download", async () => {
    const friend = Identity.create();
    const stranger = Identity.create();
    const filter = {
        acceptsSource: (source) => hex(source) === hex(lxmfHash(friend)),
        acceptsMessage: () => true,
    };
    const p = page({ filter });
    const theirs = stored(p.me, lxm(stranger, p.myHash, "from a stranger"));
    const ours = stored(p.me, lxm(friend, p.myHash, "from a friend"));
    const tStranger = p.node.hold(theirs);
    const tFriend = p.node.hold(ours);

    // As the reference and the phones answer it: LXMF's lxmf_propagation
    // returns True for a message lxmf_delivery then ignores, and records it as
    // delivered; Android's and iOS's stream link proves every push.
    assert.deepEqual(await p.push(theirs), HELD);
    assert.equal(p.decrypts(), 1, "decrypted: its source is inside the ciphertext");
    assert.equal(p.parses(), 0, "and nothing more: the drop costs nothing past the decrypt");
    assert.deepEqual(p.inbox(stranger), [], "nothing stored");
    assert.deepEqual(await p.push(ours), HELD);
    await settle();
    assert.deepEqual(p.inbox(friend), ["from a friend"]);

    await p.fetch();
    assert.deepEqual(p.node.downloads, [], "neither is downloaded");
    assert.deepEqual(p.node.purged.sort(), [tStranger, tFriend].sort(), "both purged");
    assert.deepEqual(p.inbox(stranger), []);
});

test("a push that cannot be read is refused, and left to the /get, which downloads it and purges it unread", async () => {
    const p = page();
    const sender = Identity.create();
    const other = Identity.create();
    const blob = stored(other, lxm(sender, p.myHash, "encrypted to someone else's key"));   // addressed here, unreadable
    const tid = p.node.hold(blob);

    assert.deepEqual(await p.push(blob), NOT_KEPT, "the node is told it was not kept");
    assert.ok(p.logs.some((l) => /rfed\.link push [0-9a-f]{8} decrypt failed .*: refused, left to the next \/get/.test(l)));
    await p.fetch();
    assert.deepEqual(p.node.downloads, [tid]);
    assert.deepEqual(p.node.purged, [tid]);
    assert.ok(p.logs.some((l) => l.includes(`${tid.slice(0, 8)} decrypt failed`) && l.includes("purged unread")));
});

test("a distro push still goes to the distro's handler, untouched; a push for neither address is not kept", async () => {
    const distro = Identity.create();
    const p = page({ distro });
    const sender = Identity.create();
    const fanout = stored(distro, lxm(sender, lxmfHash(distro), "to the distro"));
    assert.deepEqual(await p.push(fanout), HELD, "the distro handler's answer");
    assert.deepEqual(p.distroBlobs, [hex(fanout)], "the whole blob, as before");
    assert.deepEqual(p.emitted, [], "the device's router never sees it");
    assert.equal(p.decrypts(), 0);

    const elsewhere = Identity.create();
    const stray = stored(elsewhere, lxm(sender, lxmfHash(elsewhere), "to someone else"));
    assert.deepEqual(await p.push(stray), NOT_KEPT);
    assert.deepEqual(p.distroBlobs, [hex(fanout)]);
    assert.ok(p.logs.some((l) => l.includes("neither this device's address nor its distro's — not kept")));

    // With no distro held, the device's own still goes to the router.
    const plain = page();
    const own = stored(plain.me, lxm(sender, plain.myHash, "to the device"));
    assert.deepEqual(await plain.push(own), HELD);
    await settle();
    assert.deepEqual(plain.inbox(sender), ["to the device"]);
    assert.deepEqual(plain.distroBlobs, []);
});

test("a push not in the standard's form is answered invalid and handed to no one; so is a path no push has", async () => {
    const distro = Identity.create();
    const p = page({ distro });
    // `/lxmf/delivery` carries one bin that starts with the address it is for (RFed.md §3.4).
    for (const data of ["a str, not a bin", Buffer.alloc(16, 7), [Buffer.alloc(32, 7)], null]) {
        assert.deepEqual(await p.send("/lxmf/delivery", data), INVALID, `/lxmf/delivery ${JSON.stringify(data)}`);
    }
    // The pushes of the old protocol, and a path that is no push at all.
    const blob = stored(p.me, lxm(Identity.create(), p.myHash, "on an old path"));
    for (const path of ["/delivery", "/notify", "/propagation/stream/open"]) {
        assert.deepEqual(await p.send(path, blob), INVALID, path);
    }
    assert.equal(p.decrypts(), 0, "nothing was read");
    assert.deepEqual(p.distroBlobs, []);
    assert.deepEqual(p.emitted, []);
    assert.equal(p.logs.filter((l) => l.includes("not in the standard's form — answered invalid")).length, 7, "each said");
});

test("nothing binds rfed.link for the pushes: version 3 has no stream to open, and the page asks for none", () => {
    assert.ok(!Object.values(Rfed.PATH).some((path) => /stream/.test(path)), "no stream path in the standard's");
    const lines = app.split("\n").filter((line) => line.includes("stream/open"));
    assert.ok(lines.every((line) => /^\s*(\/\/|\*)/.test(line)), `only the history mentions one: ${lines.join(" | ")}`);
});

/** The full packing from `from` to `toHash` whose fields map is the bytes `fieldsHex` as given. */
function lxmRaw(from, toHash, content, fieldsHex) {
    const payload = Buffer.concat([Buffer.from([0x94]), MsgPack.pack(clock += 1), MsgPack.pack(Buffer.alloc(0)),
        MsgPack.pack(Buffer.from(content)), Buffer.from(fieldsHex, "hex")]);
    const dest = Buffer.from(toHash), src = lxmfHash(from);
    const hash = Cryptography.fullHash(Buffer.concat([dest, src, payload]));
    return Buffer.concat([dest, src, from.sign(Buffer.concat([dest, src, payload, hash])), payload]);
}

test("SPEC §17.14: a pushed message refused whole (its payload repeats a key, or its GROUP_ID is not 32 hex) is said once, stored nowhere, answered as taken as LXMF records it delivered, and purged by the next /get without a download", async () => {
    const p = page();
    const sender = Identity.create();
    const repeats = stored(p.me, lxmRaw(sender, p.myHash, "twice", "82" + "0f" + "a161" + "0f" + "a162"));
    const binId = stored(p.me, lxmRaw(sender, p.myHash, "bin id", "81" + "cca0" + "c420" + "ab".repeat(32)));
    const tRepeats = p.node.hold(repeats);
    const tBinId = p.node.hold(binId);
    const lines = [];
    const push = (...a) => lines.push(a.map(String).join(" "));
    const saved = { log: console.log, warn: console.warn, error: console.error };
    const appLines = p.logs.length;
    Object.assign(console, { log: push, warn: push, error: push });
    let answers;
    try {
        answers = [await p.push(repeats), await p.push(binId)];
    } finally {
        Object.assign(console, saved);
    }
    assert.deepEqual(answers, [HELD, HELD], "taken");
    assert.deepEqual(p.inbox(sender), [], "nothing stored");
    assert.deepEqual(p.emitted, [], "nothing handed to the page");
    // Every line but the trace of each push's arrival ("rfed.link push /lxmf/delivery bytes=...")
    // and the key that decrypted it ("[RATCHET] decrypt ...").
    const said = [...lines, ...p.logs.slice(appLines)].filter((l) => !/rfed\.link push \/lxmf\/delivery bytes=|^\[RATCHET\] /.test(l));
    assert.equal(said.length, 2, `one line each: ${said.join(" | ")}`);
    assert.match(said[0], /refused whole: a map at depth 1 repeats a key \(15\)/);
    assert.match(said[1], /refused: its GROUP_ID is not a str of 32 hex characters/);
    await p.fetch();
    assert.deepEqual(p.node.downloads, [], "neither is downloaded again");
    assert.deepEqual(p.node.purged.sort(), [tRepeats, tBinId].sort(), "both purged");
});
