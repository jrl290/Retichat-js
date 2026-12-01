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
 * "failed"]` when it could not keep it; `[false, "invalid"]` for data not
 * in the standard's form, which is not handed on. Until 2026-10-01 every
 * such push went to _handleDistroBlob, which refused anything not addressed
 * to the distro: on round 3 staging every propagated message to the web
 * (photos up to ~921 KB, ~27 s each) crossed the relay twice, the refused
 * push and then the /get, and was delivered only when something triggered
 * a /get.
 *
 * Now app.js _onRfedLinkPush sends a push by its address: the device's to
 * lib/lxmf's client (answerPush, which takes it as a fetched message), the
 * Distro's to _handleDistroBlob. The message stays in LXMF's store at the
 * node whatever the answer (§8), so its transient id is held (lib/lxmf,
 * kept by app.js's lxmfStore in "propagated_held", as before the switch),
 * and the next /get purges it without downloading it (LXMF_BEHAVIOUR.md
 * §7.5). The answers themselves are lxmf-tests/client.test.js's push test.
 *
 * The shipped _onRfedLinkPush, lxmfStore and PrivacyFilter.lxmfAccept cut
 * out of app.js (test_app_source.mjs) over lib/lxmf's clients and a
 * propagation node on endpoints joined in process (lxmf-tests/helpers.js).
 *
 * Run: node --test propagated_push.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Medium, addClient, addNode, introduce } from "./lxmf-tests/helpers.js";
import { Identity } from "./lib/reticulum/index.js";
import { encode, float64 } from "./lib/reticulum/msgpack.js";
import { concat, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { destinationHashFor } from "./lib/reticulum/names.js";
import { lxmfData, transientIdOf } from "./lib/lxmf/index.js";
import { addressOf, sha256 } from "./lib/hashes.js";
import { asLibraryRatchetStore, asStockRatchetFile } from "./lib/ratchet_store.js";
import { receivedRecord } from "./lib/retichat_message.js";
import { groupEntriesOf } from "./lib/group_sync.js";
import * as Rfed from "./lib/rfed.js";
import { app, compile, fn, install, memoryStorage, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const hex = (b) => Buffer.from(b).toString("hex");
const Harness = { recordInbound() {}, event() {}, error() {} };
/** The device's answers to a push (RFed.md §3.4). */
const HELD = [true];
const NOT_KEPT = [false, "failed"];
const INVALID = [false, "invalid"];

/** app.js's lxmfStore over `storage` (the ratchets are ratchets_app's, so a store that holds none). */
function appStore(storage) {
    const OwnRatchets = { store: () => ({ load: () => null, save: () => true }) };
    return fn("lxmfStore", "ownDest", { sGet: storage.sGet, sSet: storage.sSet, OwnRatchets, asLibraryRatchetStore, asStockRatchetFile, toHex, fromHex })("");
}

/** The propagation node's /get, with `onDownload(id)` awaited before a message is handed over (as the node in lxmf-tests/helpers.js answers it). */
async function hookDownloads(node, hooks) {
    await node.dest.handle("/get", async (request) => {
        node.requests.push(request.data);
        if (!request.remoteIdentity) return 0xf0;
        const mine = node.held.get(toHex(await destinationHashFor("lxmf.delivery", request.remoteIdentity))) || new Map();
        const [wants, haves] = request.data;
        if (wants === null && haves === null) return [...mine.keys()].map(fromHex);
        for (const id of haves || []) mine.delete(toHex(id));
        for (const id of wants || []) await hooks.onDownload?.(toHex(id));
        return (wants || []).filter((id) => mine.has(toHex(id))).map((id) => mine.get(toHex(id)));
    });
}

/**
 * A network with a propagation node and a sender. `page()` adds a page
 * holding identity `me` over `storage` (a reload is a second page on the
 * same storage and identity): lib/lxmf's client with app.js's lxmfStore,
 * the node as its propagation node, and app.js's _onRfedLinkPush in front
 * of it. `filter` is the client's privacy filter (none: everything is kept
 * for its source); the client's `accept` is the app's lxmfAccept, its rules
 * of step 2 past the Group id stubbed to accept; `distro` an identity the
 * page holds as its distro.
 */
async function network() {
    const medium = new Medium();
    const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
    const hooks = { onDownload: null };
    await hookDownloads(node, hooks);
    const sender = await addClient(medium, "sender");
    const downloads = () => node.requests.filter(([wants]) => Array.isArray(wants)).map(([wants]) => toHex(wants[0]));
    const purged = () => node.requests.filter(([wants, haves]) => wants === null && Array.isArray(haves)).flatMap(([, haves]) => haves.map(toHex));
    const run = async (promise) => { const done = promise.then((v) => v, (e) => { throw e; }); await medium.advance(5); return done; };

    async function page({ me = null, storage = memoryStorage(), filter = undefined, distro = null } = {}) {
        me ??= await Identity.create();
        const logs = [];
        const log = { log: (...a) => logs.push(a.join(" ")), warn: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")) };
        const accepter = install({ acceptsMessage: () => true }, { RnsClient: { _recordOf: receivedRecord }, groupEntriesOf, toHex, console: log },
            ["async lxmfAccept({ message, validity, method })"]);
        const side = await addClient(medium, "page", { identity: me, store: appStore(storage), accept: (asked) => accepter.lxmfAccept(asked), ...(filter ? { filter } : {}) });
        await introduce(side, sender);
        await side.client.setPropagationNode(node.dest.hash);
        await side.endpoint.remember({ publicKey: node.identity.publicKey, name: "lxmf.propagation" });
        const emitted = [];
        side.client.on("message", (event) => emitted.push(Buffer.from(event.message.content).toString()));
        const distroBlobs = [];
        const DistroManager = distro ? { has: true, lxmfDeliveryHash: hex(addressOf(distro.publicKey, "lxmf.delivery")) } : { has: false };
        const self = install({
            _heardOn() {},
            _lxmf: side.client,
            _handleDistroBlob: async (hash, blob) => {
                assert.equal(hex(hash), hex(Buffer.from(blob).subarray(0, 16)), "under the Distro Address it starts with");
                distroBlobs.push(hex(blob));
                return true;
            },
            _handleChannelPacket: () => assert.fail("no /channel/delivery here"),
        }, { Rfed, DistroManager, Harness, Buffer, console: log }, ["_onRfedLinkPush(link, path, data)", "_servePushes(link)"]);
        return {
            me, storage, side, logs, emitted, distroBlobs, address: side.client.address,
            /** rfed pushes `blob` as `/lxmf/delivery bin`: the page's answer. */
            push: (blob) => run(Promise.resolve(self._onRfedLinkPush(null, "/lxmf/delivery", blob))),
            /** The same while the network is busy (a push landing inside a /get): nothing moved here. */
            pushNow: (blob) => Promise.resolve(self._onRfedLinkPush(null, "/lxmf/delivery", blob)),
            /** rfed sends `data` on `path` (a push's form or not): the page's answer. */
            send: (path, data) => run(Promise.resolve(self._onRfedLinkPush(null, path, data))),
            /** The page serves the pushes on its rfed.link `link` (_servePushes). */
            serve: (link) => self._servePushes(link),
            fetch: () => run(side.client.fetch()),
        };
    }

    /** `content` from the sender to `to`, as the node stores it, returns on /get and pushes (destination | encrypted); held at the node. */
    async function held(to, content, { encryptTo = to.me, store = true } = {}) {
        const message = await sender.client.compose({ to: to.address, content, notify: false });
        const data = await lxmfData(message, encryptTo, { random: sender.endpoint.random });
        if (store) hold(data);
        return data;
    }
    function hold(data) {
        const recipient = toHex(data.subarray(0, 16));
        if (!node.held.has(recipient)) node.held.set(recipient, new Map());
        return (async () => {
            const tid = toHex(await transientIdOf(data));
            node.held.get(recipient).set(tid, data);
            return tid;
        })();
    }
    return { medium, node, sender, hooks, downloads, purged, page, held, hold };
}

test("a live push of this device's own message is taken once and answered true; the next /get purges it without downloading it", async () => {
    const net = await network();
    const p = await net.page();
    const content = "a photo's worth of text ".repeat(1_250);     // 30 KB: a request Resource on rfed.link
    const blob = await net.held(p, content, { store: false });
    const tid = await net.hold(blob);                             // rfed stores it, then pushes it
    assert.deepEqual(await p.push(blob), HELD, "the node is told the page holds it: its proof of delivery");
    assert.deepEqual(p.emitted, [content], "handed to the page, once");
    assert.ok(p.storage.sGet("propagated_held").includes(tid), "held, in lxmfStore's \"propagated_held\"");

    assert.deepEqual(await p.fetch(), { listed: 1, downloaded: 0, purged: 1 });
    assert.deepEqual(net.downloads(), [], "never fetched again");
    assert.deepEqual(net.purged(), [tid], "but purged from the node, which listed it");
    assert.deepEqual(p.emitted, [content], "and not handed on again");
    assert.deepEqual(await p.fetch(), { listed: 0, downloaded: 0, purged: 0 }, "nothing left on the node");
});

test("a message taken live is still held after a reload: the /get after it purges it without downloading it", async () => {
    const net = await network();
    const storage = memoryStorage();
    const me = await Identity.create();
    const before = await net.page({ me, storage });
    const blob = await net.held(before, "taken live, then the tab reloaded");
    const tid = toHex(await transientIdOf(blob));
    assert.deepEqual(await before.push(blob), HELD);

    const after = await net.page({ me, storage });
    assert.deepEqual(await after.fetch(), { listed: 1, downloaded: 0, purged: 1 });
    assert.deepEqual(net.downloads(), []);
    assert.deepEqual(net.purged(), [tid]);
    assert.deepEqual(after.emitted, [], "the reloaded page is not handed it again");
});

test("a push that lands while /get downloads the same message: the copy /get returns is purged and not read", async () => {
    const net = await network();
    const p = await net.page();
    const blob = await net.held(p, "both at once");
    const tid = toHex(await transientIdOf(blob));
    const answers = [];
    net.hooks.onDownload = async (id) => { if (id === tid) answers.push(await p.pushNow(blob)); };
    assert.deepEqual(await p.fetch(), { listed: 1, downloaded: 0, purged: 1 });
    assert.deepEqual(answers, [HELD]);
    assert.deepEqual(net.downloads(), [tid], "it was on its way when the push landed");
    assert.deepEqual(net.purged(), [tid]);
    assert.deepEqual(p.emitted, ["both at once"], "the returned copy never reached the page");
});

test("a push that lands between the listing and that message's download is not downloaded", async () => {
    const net = await network();
    const p = await net.page();
    const first = await net.held(p, "first, by /get");
    const second = await net.held(p, "second, live");
    const [t1, t2] = [toHex(await transientIdOf(first)), toHex(await transientIdOf(second))];
    const listed = [...net.node.held.get(toHex(p.address)).keys()];
    // Whichever /get downloads first, the other lands live meanwhile.
    net.hooks.onDownload = async (id) => {
        net.hooks.onDownload = null;
        const other = id === t1 ? second : first;
        assert.deepEqual(await p.pushNow(other), HELD);
    };
    await p.fetch();
    assert.deepEqual(net.downloads(), [listed[0]], "only the one not yet held");
    assert.deepEqual(net.purged().sort(), [t1, t2].sort(), "both purged");
    assert.deepEqual(p.emitted.sort(), ["first, by /get", "second, live"].sort());
});

test("a message /get took first: its push is answered true and not handed on again", async () => {
    const net = await network();
    const p = await net.page();
    const blob = await net.held(p, "fetched first");
    assert.deepEqual(await p.fetch(), { listed: 1, downloaded: 1, purged: 1 });
    assert.deepEqual(await p.push(blob), HELD, "already held");
    assert.deepEqual(p.emitted, ["fetched first"]);
});

test("the privacy filter on a push, as on /get: a stranger's is dropped, unread, answered as taken, and purged by the next /get without a download", async () => {
    const net = await network();
    const friend = net.sender;
    const p = await net.page({ filter: ({ sourceHex }) => (sourceHex === friend.client.addressHex ? "source" : false) });
    const stranger = await addClient(net.medium, "stranger");
    const fromStranger = await lxmfData(await stranger.client.compose({ to: p.address, content: "from a stranger", notify: false }), p.me);
    const tStranger = await net.hold(fromStranger);
    const fromFriend = await net.held(p, "from a friend");
    const tFriend = toHex(await transientIdOf(fromFriend));

    // As the reference and the phones answer it: LXMF's lxmf_propagation
    // returns True for a message lxmf_delivery then ignores, and records it as
    // delivered; Android's and iOS's stream link proves every push.
    assert.deepEqual(await p.push(fromStranger), HELD);
    assert.deepEqual(p.emitted, [], "nothing handed on");
    assert.deepEqual(await p.push(fromFriend), HELD);
    assert.deepEqual(p.emitted, ["from a friend"]);

    assert.deepEqual(await p.fetch(), { listed: 2, downloaded: 0, purged: 2 });
    assert.deepEqual(net.downloads(), [], "neither is downloaded");
    assert.deepEqual(net.purged().sort(), [tStranger, tFriend].sort(), "both purged");
    assert.deepEqual(p.emitted, ["from a friend"]);
});

test("a push that cannot be read is refused, and left to the /get, which downloads it and purges it unread", async () => {
    const net = await network();
    const p = await net.page();
    const other = await Identity.create();
    const blob = await net.held(p, "encrypted to someone else's key", { encryptTo: other });   // addressed here, unreadable
    const tid = toHex(await transientIdOf(blob));
    assert.deepEqual(await p.push(blob), NOT_KEPT, "the node is told it was not kept");
    assert.deepEqual(await p.fetch(), { listed: 1, downloaded: 1, purged: 1 });
    assert.deepEqual(net.downloads(), [tid]);
    assert.deepEqual(net.purged(), [tid]);
    assert.deepEqual(p.emitted, [], "purged unread");
});

test("a distro push still goes to the distro's handler, untouched; a push for neither address is not kept", async () => {
    const net = await network();
    const distro = await Identity.create();
    const p = await net.page({ distro });
    const distroAddress = addressOf(distro.publicKey, "lxmf.delivery");
    const fanout = concat(distroAddress, await distro.encrypt(new Uint8Array(120).fill(3)));
    assert.deepEqual(await p.push(fanout), HELD, "the distro handler's answer");
    assert.deepEqual(p.distroBlobs, [hex(fanout)], "the whole blob, as before");
    assert.deepEqual(p.emitted, [], "the device's client never sees it");

    const elsewhere = await Identity.create();
    const stray = concat(addressOf(elsewhere.publicKey, "lxmf.delivery"), await elsewhere.encrypt(new Uint8Array(120).fill(4)));
    assert.deepEqual(await p.push(stray), NOT_KEPT);
    assert.deepEqual(p.distroBlobs, [hex(fanout)]);
    assert.ok(p.logs.some((l) => l.includes("neither this device's address nor its distro's — not kept")));

    // With no distro held, the device's own still goes to the client.
    const plain = await net.page();
    assert.deepEqual(await plain.push(await net.held(plain, "to the device")), HELD);
    assert.deepEqual(plain.emitted, ["to the device"]);
    assert.deepEqual(plain.distroBlobs, []);
});

test("a push not in the standard's form is answered invalid and handed to no one", async () => {
    const net = await network();
    const distro = await Identity.create();
    const p = await net.page({ distro });
    // `/lxmf/delivery` carries one bin that starts with the address it is for (RFed.md §3.4).
    for (const data of ["a str, not a bin", Buffer.alloc(16, 7), [Buffer.alloc(32, 7)], null]) {
        assert.deepEqual(await p.send("/lxmf/delivery", data), INVALID, `/lxmf/delivery ${JSON.stringify(data)}`);
    }
    assert.deepEqual(p.distroBlobs, []);
    assert.deepEqual(p.emitted, []);
    assert.equal(p.logs.filter((l) => l.includes("not in the standard's form — answered invalid")).length, 4, "each said");
});

test("a path no push has is not served on rfed.link: the node's request gets no answer, and nothing is handed on", async () => {
    // A link answers only the paths it serves, and RFed.md §3.4 counts no
    // answer within Reticulum's own request timeout as not delivered
    // (switch-tests/SWITCH_ANSWERS.md, decision 1; until then: [false, "invalid"]).
    const net = await network();
    const distro = await Identity.create();
    const p = await net.page({ distro });
    // The device's rfed.link: the page opens it and serves the pushes on it, the node pushes on it.
    const rfed = net.medium.add("rfed");
    const rfedDest = await rfed.endpoint.addDestination(await Identity.create(), "rfed.link", { acceptLinks: true });
    let nodeEnd = null;
    rfedDest.on("link", (link) => (nodeEnd = link));
    await p.side.endpoint.remember({ publicKey: rfedDest.identity.publicKey, name: "rfed.link" });
    const link = p.side.endpoint.openLink(rfedDest.hash);
    await net.medium.advance(1);
    p.serve(link);
    await net.medium.advance(1);
    // The pushes of the old protocol, and a path that is no push at all.
    const blob = await net.held(p, "on an old path");
    for (const path of ["/delivery", "/notify", "/propagation/stream/open"]) {
        const request = nodeEnd.request(path, blob);
        const outcome = request.response.then(() => "answered", (e) => e.code);
        await net.medium.advance(30);
        assert.equal(await outcome, "timeout", `${path}: no answer`);
    }
    assert.deepEqual(p.distroBlobs, []);
    assert.deepEqual(p.emitted, []);
    assert.ok(!p.logs.some((l) => /rfed\.link push \/(delivery|notify|propagation)/.test(l)), "the page never heard them");
    assert.equal(p.side.client.held.has(toHex(await transientIdOf(blob))), false, "nothing was taken");
    // The same link serves the push's own path.
    const push = nodeEnd.request("/lxmf/delivery", blob);
    await net.medium.advance(5);
    assert.deepEqual((await push.response).data, HELD);
    assert.deepEqual(p.emitted, ["on an old path"]);
});

test("nothing binds rfed.link for the pushes: version 3 has no stream to open, and the page asks for none", () => {
    assert.ok(!Object.values(Rfed.PATH).some((path) => /stream/.test(path)), "no stream path in the standard's");
    const lines = app.split("\n").filter((line) => line.includes("stream/open"));
    assert.ok(lines.every((line) => /^\s*(\/\/|\*)/.test(line)), `only the history mentions one: ${lines.join(" | ")}`);
});

test("SPEC §17.14: a pushed message refused whole (its payload repeats a key, or its GROUP_ID is not 32 hex) is said once, handed on nowhere, answered as taken as LXMF records it delivered, and purged by the next /get without a download", async () => {
    const net = await network();
    const p = await net.page();
    /** The packing from the sender whose fields map is the bytes `fieldsHex` as given, as the node stores it. */
    const raw = async (content, fieldsHex) => {
        const payload = concat(Uint8Array.of(0x94), encode(float64(1_790_000_000)), encode(new Uint8Array(0)), encode(Buffer.from(content)), fromHex(fieldsHex));
        const dest = p.address, src = net.sender.client.address;
        const hash = sha256(concat(dest, src, payload));
        const signature = await net.sender.identity.sign(concat(dest, src, payload, hash));
        const data = concat(dest, await p.me.encrypt(concat(src, signature, payload)));
        await net.hold(data);
        return data;
    };
    const repeats = await raw("twice", "82" + "0f" + "a161" + "0f" + "a162");
    const binId = await raw("bin id", "81" + "cca0" + "c420" + "ab".repeat(32));
    const [tRepeats, tBinId] = [toHex(await transientIdOf(repeats)), toHex(await transientIdOf(binId))];
    assert.deepEqual([await p.push(repeats), await p.push(binId)], [HELD, HELD], "taken");
    assert.deepEqual(p.emitted, [], "nothing handed to the page");
    assert.equal(p.side.log.lines.filter((l) => /refused whole: .*repeats a key/.test(l.message)).length, 1, "the repeated key said once (lib/lxmf)");
    assert.equal(p.logs.filter((l) => l.includes("refused, its group id is not 32 hex")).length, 1, "the bin Group id said once (app.js lxmfAccept)");
    assert.deepEqual(await p.fetch(), { listed: 2, downloaded: 0, purged: 2 });
    assert.deepEqual(net.downloads(), [], "neither is downloaded again");
    assert.deepEqual(net.purged().sort(), [tRepeats, tBinId].sort(), "both purged");
});
