// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Test helpers: endpoints on virtual time joined by a shared medium in
// memory, and a propagation node written from LXMF_BEHAVIOUR.md §6.3 and
// §7.5 for the client to talk to.

import { Endpoint, Identity, VirtualClock, msgpack, bytes } from '../lib/reticulum/index.js';
import { sha256, systemRandom } from '../lib/reticulum/crypto.js';
import { Emitter } from '../lib/reticulum/emitter.js';
import { destinationHashFor } from '../lib/reticulum/names.js';
import { stampValue, workblock, PROPAGATION_STAMP_ROUNDS } from '../lib/lxmf/stamps.js';
import { LxmfClient, memoryStore } from '../lib/lxmf/client.js';

export const T0 = 1790100000;

/** A log that keeps its lines. */
export function keptLog() {
  const lines = [];
  const log = (level, message, details) => lines.push({ level, message, details });
  log.lines = lines;
  return log;
}

/**
 * A shared medium: what one endpoint sends reaches every other, `latency`
 * seconds later. Each endpoint's interface has what the client asks of a
 * PostInterface: its `interfaceId`, `isUp`, its events, which the test
 * emits, and its report that its node took a packet, unless `silent`.
 */
export class Medium {
  constructor(clock = new VirtualClock(T0), latency = 0) {
    this.clock = clock;
    this.latency = latency;
    this.sides = [];
    this.endpoints = [];
    this.clients = [];
    this.drop = null; // (from, raw) => true to lose a packet
    this.silent = false; // true: no interface says what its node took
  }

  add(name) {
    const log = keptLog();
    const endpoint = new Endpoint({ clock: this.clock, random: systemRandom, log });
    const side = { name, endpoint, log, sink: null, sent: [] };
    const iface = Object.assign(new Emitter(), {
      interfaceId: name,
      isUp: true,
      connect: (sink) => {
        side.sink = sink;
      },
      send: (raw, hash) => {
        side.sent.push(raw.slice());
        if (!this.silent) queueMicrotask(() => side.sink.carried([hash]));
        if (this.drop && this.drop(side, raw)) return;
        for (const other of this.sides) {
          if (other === side) continue;
          const copy = raw.slice();
          if (this.latency > 0) this.clock.after(this.latency, () => other.sink.receive(copy));
          else queueMicrotask(() => other.sink.receive(copy));
        }
      },
    });
    endpoint.attach(iface);
    this.sides.push(side);
    this.endpoints.push(endpoint);
    return side;
  }

  /** Waits until no endpoint takes on anything for a whole pass. */
  async settle() {
    for (let i = 0; i < 20000; i++) {
      const before = this.endpoints.map((e) => e._tail);
      const work = this.clients.map((c) => c._work.size);
      await new Promise((r) => setImmediate(r));
      await Promise.all([...this.endpoints.map((e) => e.idle()), ...this.clients.map((c) => c.idle())]);
      await new Promise((r) => setImmediate(r));
      const quiet = this.endpoints.every((e, j) => e._tail === before[j]) && this.clients.every((c, j) => c._work.size === 0 && work[j] === 0);
      if (quiet) return;
    }
    throw new Error('the medium did not settle');
  }

  /** Moves virtual time on by `seconds`, letting the endpoints act at each timer. */
  async advance(seconds) {
    const end = this.clock.now() + seconds;
    await this.settle();
    for (;;) {
      const due = this.clock.nextDue();
      if (due === null || due > end) break;
      this.clock.set(Math.max(this.clock.now(), due));
      this.clock.fireDue();
      await this.settle();
    }
    this.clock.set(end);
    await this.settle();
  }
}

/** An LXMF client on its own endpoint of the medium, started, and announced to the others. */
export async function addClient(medium, name, options = {}) {
  const side = medium.add(name);
  const identity = options.identity || (await Identity.create());
  const client = new LxmfClient({ endpoint: side.endpoint, identity, store: options.store || memoryStore(), uploadCost: 5, ...options });
  await client.start();
  medium.clients.push(client);
  return { ...side, identity, client };
}

/**
 * Teaches `endpoint` the key of `identity`'s lxmf.delivery, and that there is
 * a route to it (§6.4), as its announce heard now would.
 */
export async function hearDelivery(endpoint, identity) {
  const known = await endpoint.remember({ publicKey: identity.publicKey, name: 'lxmf.delivery' });
  known.lastAnnounceAt = endpoint.clock.now();
}

/** Each client hears every other's announce. */
export async function introduce(...clients) {
  for (const a of clients) {
    for (const b of clients) if (a !== b) await hearDelivery(a.endpoint, b.identity);
  }
}

/**
 * A propagation node written from LXMF_BEHAVIOUR.md §6.3 and §7.5: it takes
 * uploads whose stamps are worth at least its cost less its flexibility,
 * proves an upload sent as a packet, refuses a bad one with [0xf5] and
 * closes the link, and answers `/get` for an identified link.
 */
export async function addNode(medium, { stampCost = 8, flexibility = 3 } = {}) {
  const side = medium.add('node');
  const identity = await Identity.create();
  const dest = await side.endpoint.addDestination(identity, 'lxmf.propagation', { acceptLinks: true, resources: 'all' });
  const held = new Map(); // recipient hex -> Map(transient id hex -> LXMF data)
  const node = { ...side, identity, dest, held, uploads: [], requests: [], stampCost, flexibility, _work: new Set() };
  // The node's own work counts for settle(), as a client's does.
  node.idle = async () => {
    while (node._work.size) await Promise.allSettled([...node._work]);
  };
  const track = (promise) => {
    node._work.add(promise);
    const done = () => node._work.delete(promise);
    promise.then(done, done);
    return promise;
  };
  medium.clients.push(node);
  const take = async (entries) => {
    for (const entry of entries) {
      const data = entry.subarray(0, entry.length - 32);
      const stamp = entry.subarray(entry.length - 32);
      const tid = await sha256(data);
      const value = await stampValue(await workblock(tid, PROPAGATION_STAMP_ROUNDS), stamp);
      if (value < node.stampCost - node.flexibility) return false;
      const recipient = bytes.toHex(data.subarray(0, 16));
      if (!held.has(recipient)) held.set(recipient, new Map());
      held.get(recipient).set(bytes.toHex(tid), data);
    }
    return true;
  };
  dest.on('link', (link) => {
    link.on('data', (packet) =>
      track(
        (async () => {
          const [, entries] = msgpack.decode(packet.data);
          node.uploads.push({ as: 'packet', length: packet.data.length });
          if (await take(entries)) await packet.prove();
          else {
            await link.send(msgpack.encode([0xf5]));
            await link.close();
          }
        })(),
      ),
    );
    link.on('resource', (transfer) =>
      track(
        transfer.done.then(async (data) => {
          const [, entries] = msgpack.decode(data);
          node.uploads.push({ as: 'resource', length: data.length });
          if (!(await take(entries))) await link.close();
        }),
      ),
    );
  });
  await dest.handle('/get', async (request) => {
    node.requests.push(request.data);
    if (!request.remoteIdentity) return 0xf0;
    const mine = held.get(bytes.toHex(await destinationHashFor('lxmf.delivery', request.remoteIdentity))) || new Map();
    const [wants, haves] = request.data;
    if (wants === null && haves === null) return [...mine.keys()].sort((a, b) => mine.get(a).length - mine.get(b).length).map(bytes.fromHex);
    for (const id of haves || []) mine.delete(bytes.toHex(id));
    return (wants || []).filter((id) => mine.has(bytes.toHex(id))).map((id) => mine.get(bytes.toHex(id)));
  });
  node.announce = () =>
    dest.announce(msgpack.encode([false, Math.floor(medium.clock.now()), true, 256, 10240, [node.stampCost, node.flexibility, 18], new Map([[1, bytes.utf8('Test node')]])]));
  return node;
}
