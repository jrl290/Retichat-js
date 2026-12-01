/**
 * Delivery tickets (FIELD_TICKET, 0x0C), as LXMF handles them:
 *
 *   - no reply. LXMF answers a ticketed message with nothing but the
 *     delivery proof (LXMRouter.py delivery_packet / delivery_link_established).
 *     Until 2026-10-01 the web sent a "delivery notification" on the link for
 *     every ticketed link message, carrying the destination hash twice, so no
 *     receiver could parse it and no web sender listened for it. The web
 *     client sends no notification itself (LXMF_BEHAVIOUR.md §9);
 *   - the ticket is remembered (LXMRouter.py lxmf_delivery -> remember_ticket):
 *     from a message whose signature validated, in LXMF's form [expires,
 *     ticket(16 bytes)], expiry still ahead, as the outbound ticket for the
 *     message's source (§8.2), and only after the privacy filter (§7.4);
 *   - what lib/lxmf's client remembers, app.js keeps where OutboundTickets
 *     kept it before the switch: lxmfStore's "lxmf.tickets", in
 *     "outbound_tickets" as {source: [expires, ticket hex]}, an expired one
 *     left out when it is read back.
 *
 * lib/lxmf's clients on endpoints joined in process (lxmf-tests/helpers.js),
 * and the shipped lxmfStore cut out of app.js (test_app_source.mjs). The
 * client's own ticket rules are lxmf-tests/client.test.js's too (§8.2: the
 * newest per source, an expired one or an unknown source's not; §7.4: a
 * message the filter drops leaves no ticket).
 *
 * Run: node --test lxmf_tickets.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Buffer } from "node:buffer";
import { Medium, addClient, introduce } from "./lxmf-tests/helpers.js";
import { Field } from "./lib/lxmf/index.js";
import { decodePacket, PacketType, Context } from "./lib/reticulum/packet.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { asLibraryRatchetStore, asStockRatchetFile } from "./lib/ratchet_store.js";
import { fn, methodBody, memoryStorage, failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const hex = (b) => Buffer.from(b).toString("hex");
const now = () => Date.now() / 1000;
const pythonTicket = (bytes, expires = now() + 21 * 24 * 3600) => [expires, bytes];

/** Two clients that know each other's keys: `a` sends, `b` receives. */
async function pair(options = {}) {
    const medium = new Medium();
    const a = await addClient(medium, "a");
    const b = await addClient(medium, "b", options);
    await introduce(a, b);
    const got = [];
    b.client.on("message", (event) => got.push(event));
    return { medium, a, b, got };
}

/** Send `content` with `fields` from `a` to `b` by `method`. */
async function send({ a, b }, content, fields, method) {
    return a.client.send(await a.client.compose({ to: b.client.address, content, fields: new Map(fields), notify: false }), { method });
}

test("a ticketed message is proved, and nothing else comes back: LXMF has no ticket reply", async () => {
    const p = await pair();
    const sent = [
        await send(p, "a web ticket", [[Field.TICKET, "0123456789abcdef"]], "opportunistic"),
        await send(p, "a Python ticket", [[Field.TICKET, pythonTicket(Buffer.alloc(16, 7))]], "direct"),
        // A Resource: proved by the Resource protocol.
        await send(p, "z".repeat(3000), [[Field.TICKET, "fedcba9876543210"]], "direct"),
    ];
    await p.medium.advance(10);
    assert.deepEqual(p.got.map((e) => Buffer.from(e.message.content).toString()), ["a web ticket", "a Python ticket", "z".repeat(3000)], "all kept");
    assert.deepEqual(sent.map((o) => o.state), ["delivered", "delivered", "delivered"], "each proved");
    const back = p.b.sent.map(decodePacket);
    assert.ok(back.some((x) => x.packetType === PacketType.PROOF), "proofs came back");
    assert.deepEqual(back.filter((x) => x.packetType === PacketType.DATA && x.context === Context.NONE).map((x) => x.raw.length), [],
        "and no data: no reply to a ticket, on its own or on the link");
});

test("only a validated message's ticket in LXMF's form, unexpired and 16 bytes, is remembered", async () => {
    const p = await pair();
    for (const [why, ticket] of [
        ["the web's own ticket (a str)", "0123456789abcdef"],
        ["an expired one", pythonTicket(Buffer.alloc(16, 1), p.medium.clock.now() - 1)],   // the client's clock decides
        ["a short one", pythonTicket(Buffer.alloc(8, 1))],
        ["a long one", pythonTicket(Buffer.alloc(32, 1))],
        ["a ticket that is no bytes", [now() + 3600, "0123456789abcdef0123456789abcdef"]],
        ["a list of one", [now() + 3600]],
    ]) {
        await send(p, "x", [[Field.TICKET, ticket]], "opportunistic");
        await p.medium.advance(2);
        assert.equal(p.got.at(-1).validity, "validated", why);
        assert.equal(p.b.client.ticketFor(p.a.client.address), null, why);
    }
    assert.deepEqual(p.b.client.tickets, {}, "nothing stored");
    await send(p, "x", [[Field.TICKET, pythonTicket(Buffer.alloc(16, 2))]], "opportunistic");
    await p.medium.advance(2);
    assert.equal(hex(p.b.client.ticketFor(p.a.client.address).ticket), "02".repeat(16), "and one that is, is");
});

/** app.js's lxmfStore over `storage`; the ratchets are ratchets_app's, so a store that holds none. */
function appStore(storage, ownDest) {
    const OwnRatchets = { store: () => ({ load: () => null, save: () => true }) };
    return fn("lxmfStore", "ownDest", { sGet: storage.sGet, sSet: storage.sSet, OwnRatchets, asLibraryRatchetStore, asStockRatchetFile, toHex, fromHex })(ownDest);
}

test("lxmfStore keeps what the client remembers as \"outbound_tickets\", leaves out what has expired when it is read back, and connect() gives it to the client", async () => {
    const storage = memoryStorage();
    const store = appStore(storage, "ab".repeat(16));
    const p = await pair({ store });
    const ticket = Buffer.alloc(16, 6);
    const expires = now() + 3600;
    await send(p, "hi", [[Field.TICKET, pythonTicket(ticket, expires)]], "opportunistic");
    await p.medium.advance(2);
    const source = p.a.client.addressHex;
    assert.deepEqual(storage.sGet("outbound_tickets"), { [source]: [expires, hex(ticket)] }, "persisted as [expires, ticket]");

    // A reload keeps it; an entry that has expired since is left out.
    const stale = storage.sGet("outbound_tickets");
    stale.ab = [now() - 10, hex(Buffer.alloc(16, 1))];
    storage.sSet("outbound_tickets", stale);
    assert.deepEqual(Object.keys(await appStore(storage, "ab".repeat(16)).get("lxmf.tickets")), [source], "expired: left out when read back");
    const reloaded = await addClient(p.medium, "b again", { identity: p.b.identity, store: appStore(storage, "ab".repeat(16)) });
    assert.equal(hex(reloaded.client.ticketFor(p.a.client.address).ticket), hex(ticket), "the client reads it after a reload");

    assert.match(methodBody("async connect()"), /new LxmfClient\(\{[\s\S]*?\bstore: lxmfStore\(ownLxmfDestinationHash\(\)\),/);
});
