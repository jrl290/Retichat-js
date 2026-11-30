/**
 * Test support (not a test, not deployed): the web client's endpoint and an
 * RFed node's, two lib/reticulum endpoints joined in process on virtual time
 * (lxmf-tests/helpers.js `Medium`).
 *
 * `client` is the web client's Endpoint (the shipped methods take it as
 * `_endpoint`); `node` is the node's, holding its rfed.link destination
 * `rfed`, which accepts links and takes Resources. The client already knows
 * the node's key (`remember`), as the node's announce teaches it, so
 * `client.openLink(rfed.hash)` opens a real link: the handshake, the
 * identify, every request and response, Resources and proofs run as on the
 * network. The client's links are in `opened`, in the order opened; the
 * node's end of each one that came up is in `links`; it answers requests
 * with `rfed.handle(path, handler)` and pushes with `link.request(path,
 * data)`.
 *
 * Every packet a side sends is kept, raw, in `wire.client` or `wire.node`
 * (`packets(wire.client)` reads their headers); `drop(raw, from)` can lose
 * any of them on the way, `delay(raw, from)` hold one back that many
 * seconds of the pair's clock, and `lose(from, raws)` has that side's
 * interface report them lost. Time is `clock`'s (a VirtualClock): it moves
 * only with `advance(seconds)`, so a wait in the library (a link's
 * establishment, a request's timeout, a keepalive) is reached only when a
 * test moves the clock past it.
 */
import assert from "node:assert/strict";

import { Identity, VirtualClock } from "./lib/reticulum/index.js";
import { toHex } from "./lib/reticulum/bytes.js";
import { decodePacket, packetHash } from "./lib/reticulum/packet.js";
import { Medium, T0 } from "./lxmf-tests/helpers.js";

export { T0 };

export async function rfedPair({ clock = new VirtualClock(T0), drop = null, delay = null, latency = 0, identity = null } = {}) {
    const medium = new Medium(clock, latency);
    const client = medium.add("client");
    const node = medium.add("node");
    if (drop || delay) {
        medium.drop = (side, raw) => {
            if (drop && drop(raw, side.name)) return true;
            const seconds = delay ? delay(raw, side.name) : 0;
            if (!(seconds > 0)) return false;
            for (const other of medium.sides) {
                if (other === side) continue;
                const copy = raw.slice();
                medium.clock.after(seconds, () => other.sink.receive(copy));
            }
            return true;
        };
    }
    const nodeIdentity = identity ?? (await Identity.create());
    const rfed = await node.endpoint.addDestination(nodeIdentity, "rfed.link", { acceptLinks: true, resources: "all" });
    const links = [];
    rfed.on("link", (link) => links.push(link));
    await client.endpoint.remember({ publicKey: nodeIdentity.publicKey, name: "rfed.link" });
    // Every link the client opens, in order (the endpoint's own openLink).
    const opened = [];
    const openLink = client.endpoint.openLink.bind(client.endpoint);
    client.endpoint.openLink = (...args) => {
        const link = openLink(...args);
        opened.push(link);
        return link;
    };
    return {
        medium,
        clock: medium.clock,
        client: client.endpoint,
        node: node.endpoint,
        clientLog: client.log,
        nodeLog: node.log,
        nodeIdentity,
        rfed,
        /** The client's KnownDestination of the node's rfed.link. */
        destination: client.endpoint.known(rfed.hash),
        links,
        opened,
        wire: { client: client.sent, node: node.sent },
        settle: () => medium.settle(),
        advance: (seconds) => medium.advance(seconds),
        /** `from`'s interface reports `raws` (packets it sent) lost, as
         *  PostInterface does when an exchange fails (§5.7). */
        lose: async (from, raws, { abandoned = false, unsent = false } = {}) => {
            const side = medium.sides.find((s) => s.name === from);
            const hashes = [];
            for (const raw of raws) hashes.push(toHex(await packetHash(raw)));
            side.sink.lost({ hashes, abandoned, unsent });
        },
    };
}

/** The headers of raw packets (lib/reticulum decodePacket): `context`,
 *  `packetType`, `destination`, `data` (still encrypted on a link). */
export function packets(raws) {
    return raws.map((raw) => decodePacket(raw));
}

/**
 * Settle `pair` (and the promises around it) until `probe()` holds: a
 * failure bound only, never a wait for time to pass (the clock does not
 * move here).
 */
export async function until(pair, probe, what) {
    for (let i = 0; i < 200; i++) {
        if (probe()) return;
        await pair.settle();
        await new Promise((resolve) => setImmediate(resolve));
    }
    assert.fail(`never happened: ${what}`);
}

/**
 * Fail the test if `promise` has not settled within `ms` real milliseconds
 * (a test-failure bound only).
 */
export function within(promise, ms, label = "promise") {
    let timer;
    const bound = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} did not settle within ${ms} ms`)), ms); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
}
