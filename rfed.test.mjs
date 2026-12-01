// lib/rfed.js: RFed version 3's forms for the web, held to app-links
// src/rfed.rs's unit tests, vector for vector where the shapes meet
// (RFed-spec-next RFed.md; "rfed.rs" below is that file's test of the same
// name).
//
// > See DESIGN_PRINCIPLES.md — must be considered on every reply.

import test from "node:test";
import assert from "node:assert/strict";
import { createHash, hkdfSync } from "node:crypto";
import * as msgpack from "./lib/reticulum/msgpack.js";
import { Identity } from "./lib/reticulum/index.js";
import { destinationHashFor } from "./lib/reticulum/names.js";
import { buildAnnounce } from "./lib/reticulum/announce.js";
import { decodePacket } from "./lib/reticulum/packet.js";
import * as Rfed from "./lib/rfed.js";
import { failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const a = (byte) => Buffer.alloc(16, byte);
const hex = (b) => Buffer.from(b).toString("hex");
const pack = (v) => Buffer.from(msgpack.encode(v));
const bytes = (...b) => Buffer.from(b);
const sha256 = (data) => createHash("sha256").update(data).digest();
const hkdf = (ikm, salt, length) => Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.alloc(0), length));

// LXMF's stamp worth, recomputed here from LXStamper's definition (the
// workblock: `rounds` HKDF-SHA256 expansions of 256 bytes over the
// material's hash, salted with SHA-256(hash | msgpack uint n); the worth:
// the leading zero bits of SHA-256(workblock | stamp)), to check what the
// module's stamper made, as rfed.rs checks with post_stamp_worth.
function worth(material, stamp, rounds) {
    const hash = sha256(material);
    const parts = [];
    for (let n = 0; n < rounds; n++) {
        const salt = sha256(Buffer.concat([hash, pack(n)]));
        parts.push(hkdf(hash, salt, 256));
    }
    const result = sha256(Buffer.concat([...parts, stamp]));
    let zeros = 0;
    for (const byte of result) {
        if (byte === 0) { zeros += 8; continue; }
        zeros += Math.clz32(byte) - 24;
        break;
    }
    return zeros;
}

test("a version 3 announce is read and usable (rfed.rs a_version_3_announce_is_read_and_usable)", () => {
    const appData = pack([Buffer.from("home"), 8, 3, true]);
    const node = Rfed.readNodeAnnounce(appData);
    assert.deepEqual(node, { name: "home", cost: 8, version: 3, backup: true });
    assert.equal(Rfed.nodeUsable(node), true);
    const free = pack([Buffer.from("x"), null, 3, false]);
    assert.equal(Rfed.readNodeAnnounce(free).cost, null);
});

test("an old-version announce is read and not usable (rfed.rs an_old_version_announce_is_read_and_not_usable)", () => {
    // Today's node: [name, channel cost, version, LXMF cost, LXMF limit].
    for (const version of [1, 2]) {
        const node = Rfed.readNodeAnnounce(pack([Buffer.from("rfed"), null, version, 8, 256]));
        assert.equal(node.version, version);
        assert.equal(Rfed.nodeUsable(node), false, `version ${version} is not usable`);
        assert.equal(node.backup, false);
    }
});

test("an announce that says 3 in another form is not read (rfed.rs an_announce_that_says_3_in_another_form_is_not_read)", () => {
    // Version 3 with today's five elements, with a str name, or no bool.
    const five = pack([Buffer.from("n"), null, 3, null, null]);
    const text = pack(["n", null, 3, true]);
    const nobool = pack([Buffer.from("n"), null, 3, null]);
    for (const appData of [five, text, nobool]) assert.equal(Rfed.readNodeAnnounce(appData), null);
    assert.equal(Rfed.readNodeAnnounce(bytes(0xc0)), null, "nil");
    assert.equal(Rfed.readNodeAnnounce(bytes(0x92, 0xc0, 0xc0)), null, "too short");
});

test("the requests are the standard's forms (rfed.rs the_requests_are_the_standards_forms)", () => {
    const ch = a(1);
    const value = (b) => msgpack.decode(b);
    assert.deepEqual(value(Rfed.hello(true, null)), [true, null]);
    assert.deepEqual(value(Rfed.hello(false, 3600)), [false, 3600]);
    assert.deepEqual(value(Rfed.channelSubscribe(ch, true)), [ch, true]);
    assert.deepEqual(value(Rfed.channelUnsubscribe(ch)), ch);
    assert.deepEqual(value(Rfed.channelPull(ch)), ch);
    assert.deepEqual(value(Rfed.channelPublish(ch, Buffer.from("post"), null)), [ch, Buffer.from("post"), null]);
    assert.deepEqual(value(Rfed.channelPublish(ch, Buffer.from("post"), Buffer.alloc(32, 7))), [ch, Buffer.from("post"), Buffer.alloc(32, 7)]);
    assert.deepEqual(value(Rfed.distroRegister(Buffer.alloc(64, 1), Buffer.alloc(64, 2))), [Buffer.alloc(64, 1), Buffer.alloc(64, 2)]);
    assert.deepEqual(value(Rfed.distroUnregister(a(3))), a(3));
    assert.deepEqual(value(Rfed.distroAnnounce(Buffer.from("ann"), true)), [Buffer.from("ann"), true]);
    assert.deepEqual(Rfed.nothing(), bytes(0xc0));
    assert.deepEqual(value(Rfed.distroSync(Buffer.from("marked"))), Buffer.from("marked"));
    assert.deepEqual(value(Rfed.notifyRegister(Buffer.alloc(64, 4), a(5))), [Buffer.alloc(64, 4), a(5)]);
    assert.deepEqual(value(Rfed.notifyRegister(Buffer.alloc(64, 4), null)), [Buffer.alloc(64, 4), null]);
    assert.deepEqual(value(Rfed.notifyUnregister(a(6), null)), [a(6), null]);
    // An address may be given as 32 hex, as the web's stores keep it.
    assert.deepEqual(Rfed.channelSubscribe(hex(ch), false), Rfed.channelSubscribe(ch, false));
    assert.throws(() => Rfed.channelPull(Buffer.alloc(15)), /16 bytes/);
    assert.throws(() => Rfed.hello(true, -1), /seconds/);
});

test("bytes are bin, never a packed value inside a bin (rfed.rs bytes_are_bin_never_a_packed_value_inside_a_bin)", () => {
    // CHECK_THESE_THINGS_FIRST §11: the channel is a bin of 16, not the
    // bytes of a packed bin inside another bin.
    assert.deepEqual(Rfed.channelSubscribe(a(9), false).subarray(0, 3), bytes(0x92, 0xc4, 16));
    assert.deepEqual(Rfed.hello(true, null), bytes(0x92, 0xc3, 0xc0));
});

test("answers are accepted or refused with their reason (rfed.rs answers_are_accepted_or_refused_with_their_reason)", () => {
    const read = (b) => Rfed.readAccepted(Rfed.decode(b));
    assert.equal(read(pack(Rfed.pushAnswer(true))).ok, true);
    assert.equal(read(pack([true])).ok, true);
    const refused = read(pack([false, "no_hello"]));
    assert.equal(Rfed.isRefused(refused, Rfed.REASON.NO_HELLO), true);
    assert.equal(refused.reason, "no_hello");
    assert.equal(Rfed.describe(refused), "refused: no_hello");
    // Today's bare true and byte codes are not the standard's forms.
    assert.equal(read(bytes(0xc3)).kind, "unreadable");
    assert.equal(read(bytes(0x91, 0xcc, 0xf5)).kind, "unreadable");
    assert.equal(read(pack([false])).kind, "unreadable");
    assert.equal(read(bytes(0x91, 0xc3, 0xc0)).kind, "unreadable", "trailing bytes");
    assert.equal(Rfed.decode(bytes(0x91, 0xc3, 0xc0)), undefined);
    const none = Rfed.unanswered("the link closed");
    assert.equal(none.kind, "unanswered");
    assert.equal(none.reason, "no answer");
    assert.equal(Rfed.describe(none), "no answer (the link closed)");
});

test("the answer to /backup names a link address or none (RFed.md §7.2; rfed_app.rs the_backup_request_says_nothing_and_its_answer_names_a_link_address_or_none)", () => {
    const read = (b) => Rfed.readBackup(Rfed.decode(b));
    assert.equal(Rfed.PATH.BACKUP, "/backup");
    assert.deepEqual(Rfed.nothing(), bytes(0xc0), "its data is nil");
    assert.deepEqual(read(pack([true, a(7)])), { ok: true, link: a(7).toString("hex") });
    assert.deepEqual(read(pack([true, null])), { ok: true, link: null }, "nil: none to name");
    assert.equal(read(pack([false, "no_hello"])).reason, "no_hello");
    assert.equal(read(pack([true, Buffer.from([1, 2])])).kind, "unreadable", "two bytes are no link address");
    assert.equal(read(pack([true])).kind, "unreadable", "true alone names nothing");
});

const helloAnswerBytes = () => pack([
    true,
    [[a(1), true]],
    [[a(2), false]],
    [[a(3), a(4)], [a(5), null]],
    [[a(1), 2], [a(2), 1]],
    3,
    null,
]);

test("the hello's answer is read by position (rfed.rs the_hellos_answer_is_read_by_position)", () => {
    const answer = Rfed.readHello(Rfed.decode(helloAnswerBytes()));
    assert.equal(answer.ok, true);
    assert.deepEqual(answer.channels, [[hex(a(1)), true]]);
    assert.deepEqual(answer.distros, [[hex(a(2)), false]]);
    assert.deepEqual(answer.relays, [[hex(a(3)), hex(a(4))], [hex(a(5)), null]]);
    assert.deepEqual(answer.waiting, [[hex(a(1)), 2], [hex(a(2)), 1]]);
    assert.equal(answer.lxmfHeld, 3);
    assert.equal(answer.vipCost, null);
    assert.equal(Rfed.waitingUnder(answer, hex(a(1))), 2);

    const empty = Rfed.readHello(Rfed.decode(pack([true, [], [], [], [], 0, 0])));
    assert.equal(empty.vipCost, 0, "a VIP asked no stamp");

    assert.equal(Rfed.isRefused(Rfed.readHello(Rfed.decode(pack([false, "is_distro"]))), Rfed.REASON.IS_DISTRO), true);
    assert.equal(Rfed.readHello(Rfed.decode(pack([true, []]))).kind, "unreadable");
    // Today's bare true.
    assert.equal(Rfed.readHello(Rfed.decode(bytes(0xc3))).kind, "unreadable");
});

test("a page is read with its more (rfed.rs a_page_is_read_with_its_more)", () => {
    const page = Rfed.readPage(Rfed.decode(pack([true, [Buffer.from("one"), Buffer.from("two")], true])));
    assert.deepEqual(page, { ok: true, items: [Buffer.from("one"), Buffer.from("two")], more: true });
    assert.deepEqual(Rfed.readPage(Rfed.decode(pack([true, [], false]))), { ok: true, items: [], more: false });
    // Today's channel page: [[[hash, post], ...], more].
    assert.equal(Rfed.readPage(Rfed.decode(pack([[], false]))).ok, false);
    assert.equal(Rfed.readPage(Rfed.decode(pack([true, [[a(1), Buffer.from("p")]], false]))).ok, false, "a pair is no post");
});

test("the pushes are read and answered (rfed.rs the_pushes_are_read_and_answered)", () => {
    // As the link hands a push over: decoded.
    const push = Rfed.decode(pack([a(7), Buffer.from("post")]));
    assert.deepEqual(Rfed.readChannelDelivery(push), { channel: a(7), post: Buffer.from("post") });
    assert.equal(Rfed.readChannelDelivery(Rfed.decode(pack(Buffer.from("post")))), null, "today's push is one byte string");
    const message = Buffer.alloc(40, 9);
    assert.deepEqual(Rfed.readLxmfDelivery(Rfed.decode(pack(message))), message);
    assert.equal(Rfed.readLxmfDelivery(Buffer.alloc(16, 9)), null, "no more than an address");
    assert.deepEqual(pack(Rfed.pushAnswer(true)), bytes(0x91, 0xc3));
    assert.deepEqual(Rfed.decode(pack(Rfed.pushAnswer(false))), [false, "failed"]);
    assert.deepEqual(Rfed.decode(pack(Rfed.PUSH_INVALID)), [false, "invalid"]);
});

test("a push's path is told from the path hash its request carries", () => {
    const hashOf = (path) => sha256(Buffer.from(path, "utf8")).subarray(0, 16);
    assert.equal(Rfed.pushPath(hashOf("/channel/delivery")), Rfed.PATH.CHANNEL_DELIVERY);
    assert.equal(Rfed.pushPath(hashOf("/lxmf/delivery")), Rfed.PATH.LXMF_DELIVERY);
    // Today's pushes are no push of the standard's.
    assert.equal(Rfed.pushPath(hashOf("/delivery")), null);
    assert.equal(Rfed.pushPath(hashOf("/notify")), null);
});

test("a push is answered as the standard has it (rfed.rs the_hello_opening_accepts_only_the_hellos_answer, its pushes)", async () => {
    const keeps = () => true;
    const fails = () => false;
    const message = Buffer.alloc(40, 9);
    assert.deepEqual(pack(Rfed.answerPush("/lxmf/delivery", message, keeps)), bytes(0x91, 0xc3));
    assert.deepEqual(Rfed.answerPush("/lxmf/delivery", message, fails), [false, "failed"]);
    let asked = false;
    const sees = () => { asked = true; return true; };
    assert.deepEqual(Rfed.answerPush("/channel/delivery", Buffer.from("not an array"), sees), [false, "invalid"],
        "a push not of the standard's form is refused as invalid");
    assert.equal(asked, false, "and the app is not handed it");
    assert.deepEqual(Rfed.answerPush(null, message, sees), [false, "invalid"], "nor one on another path");
    assert.equal(asked, false);
    // A keep that answers later: the answer waits for it.
    assert.deepEqual(await Rfed.answerPush("/lxmf/delivery", message, () => Promise.resolve(true)), [true]);
    assert.deepEqual(await Rfed.answerPush("/lxmf/delivery", message, () => Promise.reject(new Error("x"))), [false, "failed"]);
});

test("a post's hash, id and stamp (rfed.rs a_posts_hash_id_and_stamp)", async () => {
    const channel = a(1);
    const post = Buffer.from("a post");
    const hash = Rfed.postHash(channel, post);
    assert.deepEqual(hash, createHash("sha256").update(Buffer.concat([channel, post])).digest());
    assert.deepEqual(Rfed.postId(channel, post), hash.subarray(0, 16));
    assert.equal(await Rfed.postStamp(channel, post, 0), null, "no cost, no stamp");
    assert.equal(await Rfed.postStamp(channel, post, null), null, "no cost said, no stamp");
    const stamp = await Rfed.postStamp(channel, post, 6);
    assert.equal(stamp.length, 32);
    assert.ok(worth(Buffer.concat([channel, post]), stamp, Rfed.POST_EXPAND_ROUNDS) >= 6, "worth the cost, as a node checks it");
});

const own = () => ({
    channels: [[hex(a(1)), true], [hex(a(2)), false], [hex(a(3)), false]],
    distros: [hex(a(10)), hex(a(11))],
    relays: [[hex(a(20)), hex(a(30))]],
});

const none = { ok: true, channels: [], distros: [], relays: [], waiting: [], lxmfHeld: 0, vipCost: null };

test("a first hello registers everything and pulls nothing (rfed.rs a_first_hello_registers_everything_and_pulls_nothing)", () => {
    const after = Rfed.afterHello(own(), none);
    assert.deepEqual(after.subscribe, own().channels);
    assert.deepEqual(after.unsubscribe, []);
    assert.deepEqual(after.registerDistros, [hex(a(10)), hex(a(11))]);
    assert.deepEqual(after.announceDistros, [hex(a(10)), hex(a(11))]);
    assert.deepEqual(after.registerRelays, [[hex(a(20)), hex(a(30))]]);
    assert.ok(after.pullChannels.length === 0 && !after.pullDistros && !after.fetchLxmf);
});

test("a later hello sends only the differences and pulls what is wanted (rfed.rs a_later_hello_sends_only_the_differences_and_pulls_what_is_wanted)", () => {
    const answer = {
        ok: true,
        // a(2)'s wake flag differs; a(4) is no longer wanted; a(3) was lost.
        channels: [[hex(a(1)), true], [hex(a(2)), true], [hex(a(4)), false]],
        // a(10) held with its announce, a(11) without, a(12) not wanted.
        distros: [[hex(a(10)), true], [hex(a(11)), false], [hex(a(12)), true]],
        relays: [[hex(a(20)), hex(a(30))], [hex(a(21)), null]],
        // Under a(4), a channel no longer wanted, nothing is pulled.
        waiting: [[hex(a(1)), 2], [hex(a(4)), 5], [hex(a(11)), 1], [hex(a(3)), 0]],
        lxmfHeld: 1,
        vipCost: null,
    };
    const after = Rfed.afterHello(own(), answer);
    assert.deepEqual(after.subscribe, [[hex(a(2)), false], [hex(a(3)), false]]);
    assert.deepEqual(after.unsubscribe, [hex(a(4))]);
    assert.deepEqual(after.registerDistros, []);
    assert.deepEqual(after.announceDistros, [hex(a(11))]);
    assert.deepEqual(after.unregisterDistros, [hex(a(12))]);
    assert.deepEqual(after.registerRelays, []);
    assert.deepEqual(after.unregisterRelays, [[hex(a(21)), null]]);
    assert.deepEqual(after.pullChannels, [hex(a(1))]);
    assert.equal(after.pullDistros, true);
    assert.equal(after.fetchLxmf, true);
    assert.match(Rfed.afterHelloSummary(after), /subscribe 2, unsubscribe 1, .*pull 1 channel\(s\), the Distros, LXMF/);
});

test("the web's own registrations: every channel with wake false, its Distro, no relays", () => {
    // The browser is never woken (the plan's §6): a channel the node lists
    // with wake true is subscribed again with false.
    const web = { channels: [[hex(a(1)), false]], distros: [], relays: [] };
    const after = Rfed.afterHello(web, { ...none, channels: [[hex(a(1)), true]] });
    assert.deepEqual(after.subscribe, [[hex(a(1)), false]]);
    assert.deepEqual(after.unsubscribe, []);
    // Upper-case hex from a store reads as the node's lower case.
    assert.deepEqual(Rfed.afterHello({ channels: [[hex(a(1)).toUpperCase(), false]] }, { ...none, channels: [[hex(a(1)), false]] }).subscribe, []);
});

test("the addresses are the standard's (rfed.rs the_addresses_are_the_standards, the_link_address_is_rfed_link_under_the_nodes_identity)", async () => {
    const identity = await Identity.create();
    const hash = identity.hash;
    // A destination's address: the first 16 bytes of the SHA-256 of its
    // name hash (the first 10 bytes of the SHA-256 of the name) and the
    // identity hash; and lib/reticulum's own, which the endpoint looks up.
    const address = async (name) => {
        const own = hex(sha256(Buffer.concat([sha256(name).subarray(0, 10), hash])).subarray(0, 16));
        assert.equal(hex(await destinationHashFor(name, identity)), own, `${name}: lib/reticulum's address`);
        return own;
    };
    assert.equal(Rfed.linkAddress(hash), await address("rfed.link"));
    assert.equal(Rfed.linkAddress(hex(hash)), Rfed.linkAddress(hash), "the identity hash as hex");
    assert.equal(Rfed.distroAddress(hash), await address("lxmf.delivery"));
    assert.equal(Rfed.propagationAddress(hash), await address("lxmf.propagation"));
});

test("a Distro's announce is laid out and signed as Reticulum does (rfed.rs a_distros_announce_is_laid_out_and_signed_as_reticulum_does)", async () => {
    const distro = await Identity.create();
    const address = Buffer.from(Rfed.distroAddress(distro.hash), "hex");
    const key = Buffer.from(distro.publicKey);
    const appData = pack([null, null, [0xd0]]);
    for (const ratchet of [null, Buffer.alloc(32, 5)]) {
        const announce = await Rfed.distroAnnounceData(distro, { ratchet, appData });
        const r = ratchet ? 32 : 0;
        assert.equal(announce.length, 64 + 10 + 10 + r + 64 + appData.length);
        assert.deepEqual(announce.subarray(0, 64), key);
        assert.deepEqual(announce.subarray(64, 74), Rfed.lxmfDeliveryNameHash());
        const time = announce.subarray(74, 84).subarray(5).readUIntBE(0, 5);
        assert.ok(Math.floor(Date.now() / 1000) - time <= 2, "the time in whole seconds, 5 bytes");
        if (ratchet) assert.deepEqual(announce.subarray(84, 116), ratchet);
        const signature = announce.subarray(84 + r, 148 + r);
        assert.deepEqual(announce.subarray(148 + r), appData);
        const signed = Buffer.concat([address, announce.subarray(0, 84 + r), appData]);
        assert.equal(await distro.verify(signed, signature), true, "signed as Reticulum signs an announce");
    }
    assert.deepEqual(Rfed.lxmfDeliveryNameHash(), createHash("sha256").update("lxmf.delivery").digest().subarray(0, 10));
});

test("a Distro's announce is what Reticulum's own announce makes of the same parts", async () => {
    // The web's Reticulum stack builds an announce the same way
    // (lib/reticulum announce.js buildAnnounce): with the same random bytes
    // and the same second, the two are byte for byte the same.
    const distro = await Identity.create();
    const appData = pack([Buffer.from("name"), null, [0xd0]]);
    const random = Buffer.from([1, 2, 3, 4, 5]);
    const nowMs = 1_800_000_000_000;
    for (const ratchet of [null, Buffer.alloc(32, 9)]) {
        const raw = await buildAnnounce({
            identity: distro, nameHash: Rfed.lxmfDeliveryNameHash(), destinationHash: Buffer.from(Rfed.distroAddress(distro.hash), "hex"),
            ratchet, appData, random5: random, emittedAt: nowMs / 1000,
        });
        assert.deepEqual(await Rfed.distroAnnounceData(distro, { ratchet, appData, nowMs, random }), Buffer.from(decodePacket(raw).data));
    }
});

test("a Distro registration is signed by the Distro over the device's key (rfed.rs a_distro_registration_is_signed_by_the_distro_over_the_devices_key)", async () => {
    const distro = await Identity.create();
    const device = await Identity.create();
    const key = device.publicKey;
    const signature = await Rfed.distroRegistrationSignature(distro, key);
    assert.equal(signature.length, 64);
    assert.equal(await distro.verify(key, signature), true);
    assert.equal(await device.verify(key, signature), false, "the Distro's signature, not the device's");
});

test("LXMF's terms are read from its announce (rfed.rs lxmfs_terms_are_read_from_its_announce)", () => {
    // LXMF 1.1.1: [legacy, timebase, state, per-transfer kB, per-sync kB, [cost, flex, peering], metadata]
    const appData = pack([false, 1_700_000_000, true, 256, 10240, [16, 8, 18], new Map()]);
    const terms = Rfed.readPropagationTerms(appData);
    assert.deepEqual(terms, { cost: 16, flexibility: 8, limit: 256_000 });
    assert.equal(Rfed.propagationAsks(terms), 8);
    assert.equal(Rfed.propagationAsks({ cost: 2, flexibility: 3, limit: null }), 0);
    assert.equal(Rfed.readPropagationTerms(pack([false])), null);
});

test("a Distro Sync message is marked and stamped over mark and message (rfed.rs a_distro_sync_message_is_marked_and_stamped_over_mark_and_message)", async () => {
    const message = Buffer.concat([a(7), Buffer.from("the part encrypted to the Distro")]);
    // LXMF's propagation stamp (1000 rounds) is the page's to make; here a
    // stamper of 2 rounds stands in for it, to check the material and the
    // worth without a minute of hashing.
    const ROUNDS = 2;
    const stamper = async (material, cost) => {
        for (let n = 0; ; n++) {
            const stamp = createHash("sha256").update(`stamp ${n}`).digest();
            if (worth(material, stamp, ROUNDS) >= cost) return stamp;
        }
    };
    const data = await Rfed.distroSyncMessage(message, 6, stamper);
    assert.deepEqual(data.subarray(0, 16), Buffer.from("rfed.distro.sync"));
    assert.deepEqual(data.subarray(16, 16 + message.length), message);
    assert.equal(data.length, 16 + message.length + 32);
    assert.ok(worth(data.subarray(0, data.length - 32), data.subarray(data.length - 32), ROUNDS) >= 6);
    assert.deepEqual(Rfed.decode(Rfed.distroSync(data)), data);
    await assert.rejects(Rfed.distroSyncMessage(a(7), 0, stamper), /16-byte address/, "no message after the address");
    await assert.rejects(Rfed.distroSyncMessage(message, 0, async () => null), /no stamp/);
    assert.deepEqual(Rfed.splitDistroMessage(message), [hex(a(7)), Buffer.from("the part encrypted to the Distro")]);
    assert.equal(Rfed.splitDistroMessage(a(7)), null);
    assert.deepEqual(Rfed.transientId(message), createHash("sha256").update(message).digest());
});

test("nothing in the module holds state or touches the network", async () => {
    const { readFile } = await import("node:fs/promises");
    const src = await readFile(new URL("./lib/rfed.js", import.meta.url), "utf8");
    for (const forbidden of [/setTimeout|setInterval/, /\bfetch\(/, /localStorage/, /\.sendRequest/, /^let\s/m]) {
        assert.doesNotMatch(src, forbidden);
    }
});
