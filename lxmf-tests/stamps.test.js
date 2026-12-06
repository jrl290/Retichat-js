// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Making a stamp for a recipient (LXMF_BEHAVIOUR.md §8.4): the cost from the
// recipient's announces, a ticket first, the work one stamp at a time in the
// order the messages were sent, the send waiting for its stamp, the method
// chosen with the stamp counted, the highest cost the application sets, and
// the Web Worker the work runs in; and the propagation node's stamp (§8.3),
// made the same way. A send tells the stamps made for it.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { msgpack, bytes } from '../lib/reticulum/index.js';
import { Context, decodePacket, encodePacket, PacketType } from '../lib/reticulum/packet.js';
import { STAMP_COST_SECONDS, memoryStore } from '../lib/lxmf/client.js';
import { Field } from '../lib/lxmf/fields.js';
import { MAX_OPPORTUNISTIC_CONTENT } from '../lib/lxmf/message.js';
import { StampMaker } from '../lib/lxmf/stamp_maker.js';
import { MESSAGE_STAMP_ROUNDS, PROPAGATION_STAMP_ROUNDS, findStamp, findStampFrom, stampValue, ticketStamp, workblock } from '../lib/lxmf/stamps.js';
import { midstate } from '../lib/lxmf/sha256.js';
import { Medium, addClient, addNode, introduce } from './helpers.js';

const hex = bytes.toHex;

async function pair(options = {}) {
  const medium = new Medium();
  const a = await addClient(medium, 'alice', options.alice);
  const b = await addClient(medium, 'bob', options.bob);
  await introduce(a, b);
  return { medium, a, b };
}

function messagesOf(client) {
  const got = [];
  client.on('message', (m) => got.push(m));
  return got;
}

// Bob announces his delivery address with `cost` as element 1 (§4.1).
async function bobAsks(medium, b, cost) {
  await b.client.delivery.announce(msgpack.encode([null, cost, []]));
  await medium.advance(1);
}

const realTime = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test('the cost a recipient asks comes from its latest announce: nil and anything but 1 to 254 ask none; kept across reloads; forgotten after 45 days (§8.4)', async () => {
  const store = memoryStore();
  const { medium, a, b } = await pair({ alice: { store } });
  const asked = () => a.client.costAskedBy(b.client.address);
  assert.equal(asked(), null, 'no announce known: none');
  await bobAsks(medium, b, 8);
  assert.equal(asked(), 8);
  assert.equal((await store.get('lxmf.stamp_costs'))[b.client.addressHex].cost, 8, 'kept in the store');
  await bobAsks(medium, b, null);
  assert.equal(asked(), null, 'a nil replaces it');
  for (const odd of [0, 255, -1, 1.5, 'eight']) {
    await bobAsks(medium, b, 8);
    await bobAsks(medium, b, odd);
    assert.equal(asked(), null, `${JSON.stringify(odd)} asks none`);
  }
  await bobAsks(medium, b, 1);
  assert.equal(asked(), 1);
  await bobAsks(medium, b, 254);
  assert.equal(asked(), 254);
  // Kept across reloads: a client on the same store knows it.
  const again = await addClient(medium, 'alice again', { identity: a.identity, store });
  assert.equal(again.client.costAskedBy(b.client.address), 254);
  // Forgotten 45 days after the announce that told it.
  medium.clock.set(medium.clock.now() + STAMP_COST_SECONDS - 10);
  assert.equal(asked(), 254);
  medium.clock.set(medium.clock.now() + 20);
  assert.equal(asked(), null);
});

test('an answer to a path request tells the cost too, as any announce does (§8.4)', async () => {
  const { medium, a, b } = await pair();
  await b.client.delivery.announce(msgpack.encode([null, 12, []]));
  const announce = b.sent.map((raw) => decodePacket(raw)).find((p) => p && p.packetType === PacketType.ANNOUNCE);
  assert.ok(announce, "bob's announce");
  // The same announce, as an answer to a path request: only its context differs.
  const answer = encodePacket({ ...announce, context: Context.PATH_RESPONSE });
  const heard = [];
  a.endpoint.on('announce', (x) => heard.push(x.pathResponse));
  await a.sink.receive(answer);
  await medium.settle();
  assert.ok(heard.includes(true), 'heard as a path answer');
  assert.equal(a.client.costAskedBy(b.client.address), 12);
});

test('a message to a recipient that asks a cost goes once its stamp is made; the stamp meets the cost, is not in the hash, and counts in the method (§8.4)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  await bobAsks(medium, b, 8);
  const message = await a.client.compose({ to: b.client.address, content: 'z'.repeat(270), notify: false });
  assert.ok(message.contentSize <= MAX_OPPORTUNISTIC_CONTENT && message.representation === 'opportunistic', 'without a stamp it would go opportunistically');
  const outgoing = a.client.send(message, { method: 'opportunistic' });
  assert.equal(outgoing.state, 'stamping', 'not sent until its stamp is ready');
  assert.deepEqual(outgoing.stamping, { cost: 8, for: 'recipient' });
  const told = [];
  outgoing.on('stamping', ({ cost }) => told.push(cost));
  const stamped = new Promise((resolve) => outgoing.once('stamped', resolve));
  const ready = await outgoing.ready;
  assert.deepEqual(told, [8]);
  assert.equal(ready, outgoing.message);
  const made = await stamped;
  assert.deepEqual({ cost: made.cost, for: made.for }, { cost: 8, for: 'recipient' });
  assert.equal(typeof made.started, 'number', 'its work started before it was made (§8.5)');
  assert.equal(outgoing.stamping, null);
  assert.equal(outgoing.message.stamp.length, 32);
  assert.equal(outgoing.message.hashHex, message.hashHex, 'the stamp is in neither the hash nor the signature');
  assert.equal(hex(outgoing.message.signature), hex(message.signature));
  assert.equal(outgoing.message.contentSize, message.contentSize + 34, 'a 32-byte stamp adds 34 bytes');
  assert.equal(outgoing.message.representation, 'packet');
  await medium.advance(5);
  assert.equal(outgoing.state, 'delivered');
  assert.deepEqual(outgoing.methods, ['direct'], 'its stamp took it past the opportunistic limit, so it went directly');
  assert.equal(got.length, 1);
  const read = got[0].message;
  assert.equal(hex(read.stamp), hex(outgoing.message.stamp));
  assert.equal(read.hashHex, message.hashHex);
  assert.ok((await stampValue(await workblock(read.hash, MESSAGE_STAMP_ROUNDS), read.stamp)) >= 8, 'worth at least the cost');
  assert.equal(got[0].validity, 'validated');
});

test('a ticket from the recipient comes first: its stamp at once, no work, whatever the cost, and also when none is asked (§8.4)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  const ticket = new Uint8Array(16).fill(9);
  const gift = await b.client.compose({ to: a.client.address, content: 'a ticket for you', fields: new Map([[Field.TICKET, [Math.floor(medium.clock.now()) + 86400, ticket]]]), notify: false });
  b.client.send(gift, { method: 'opportunistic' });
  await medium.advance(1);
  assert.ok(a.client.ticketFor(b.client.address), 'the ticket is remembered (§8.2)');
  for (const cost of [null, 8, 40]) {
    await bobAsks(medium, b, cost);
    const message = await a.client.compose({ to: b.client.address, content: `at cost ${cost}`, notify: false });
    const outgoing = a.client.send(message, { method: 'opportunistic' });
    assert.notEqual(outgoing.state, 'stamping', `no work at cost ${cost}`);
    await outgoing.ready;
    assert.equal(hex(outgoing.message.stamp), hex(await ticketStamp(ticket, message.hash)), `the ticket's stamp at cost ${cost}`);
    assert.equal(outgoing.message.contentSize, message.contentSize + 18, 'a ticket stamp adds 18 bytes');
    await medium.advance(2);
    assert.equal(outgoing.state, 'delivered');
  }
  assert.equal(a.client.stamps.pending, 0);
  assert.equal(got.length, 3);
});

test('stamps that take work are made one at a time, in the order the messages were sent (§8.4)', async () => {
  const { medium, a, b } = await pair();
  await bobAsks(medium, b, 6);
  const messages = [];
  for (const n of [1, 2, 3]) messages.push(await a.client.compose({ to: b.client.address, content: `number ${n}`, notify: false }));
  const order = [];
  const sends = messages.map((m, i) => {
    const outgoing = a.client.send(m, { method: 'opportunistic' });
    outgoing.ready.then(() => order.push(i + 1));
    return outgoing;
  });
  assert.equal(a.client.stamps.pending, 3, 'all three wait for the work');
  await Promise.all(sends.map((o) => o.ready));
  assert.deepEqual(order, [1, 2, 3]);
  await medium.advance(3);
  assert.ok(sends.every((o) => o.state === 'delivered'));
});

test('with no highest cost set, the work goes on until the send is cancelled, then it stops, and the message is not sent (§8.4)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  await bobAsks(medium, b, 40);
  const message = await a.client.compose({ to: b.client.address, content: 'too dear', notify: false });
  const outgoing = a.client.send(message, { method: 'opportunistic' });
  assert.equal(outgoing.state, 'stamping');
  await realTime(400);
  assert.equal(outgoing.state, 'stamping', 'still working, with no highest cost');
  assert.equal(a.client.stamps.pending, 1);
  assert.equal(outgoing.cancel('the user cancelled it'), true);
  assert.equal(outgoing.state, 'failed');
  assert.equal(outgoing.error.code, 'cancelled');
  await assert.rejects(outgoing.ready, { code: 'cancelled' });
  await medium.advance(3);
  assert.equal(a.client.stamps.pending, 0, 'the work stopped');
  assert.equal(got.length, 0, 'nothing went');
  // A later message to the same recipient gets its own stamp.
  await bobAsks(medium, b, 6);
  const next = a.client.send(await a.client.compose({ to: b.client.address, content: 'cheaper', notify: false }), { method: 'opportunistic' });
  await medium.advance(3);
  assert.equal(next.state, 'delivered');
});

test('a stamp of work above the highest cost is not made: the send fails at once and nothing goes; a send may allow more; a ticket needs no work (the max stamp setting)', async () => {
  const { medium, a, b } = await pair({ alice: { maxStampCost: 10 } });
  const got = messagesOf(b.client);
  await bobAsks(medium, b, 12);
  const message = await a.client.compose({ to: b.client.address, content: 'dearer than the setting', notify: false });
  const refused = a.client.send(message, { method: 'opportunistic' });
  await assert.rejects(refused.ready, { code: 'stamp-cost' });
  assert.equal(refused.state, 'failed');
  assert.equal(refused.stampCostAsked, 12);
  assert.equal(a.client.stamps.pending, 0, 'no work was started');
  await medium.advance(2);
  assert.equal(got.length, 0, 'nothing went');
  const allowed = a.client.send(message, { method: 'opportunistic', maxStampCost: 12 });
  assert.equal(allowed.state, 'stamping', 'the user allowed this one');
  await allowed.ready;
  await medium.advance(3);
  assert.equal(allowed.state, 'delivered');
  assert.equal(got.length, 1);
  // A ticket stamp takes no work, so the setting does not stop it.
  const ticket = new Uint8Array(16).fill(5);
  b.client.send(await b.client.compose({ to: a.client.address, content: 'a ticket', fields: new Map([[Field.TICKET, [Math.floor(medium.clock.now()) + 86400, ticket]]]), notify: false }), { method: 'opportunistic' });
  await medium.advance(1);
  const withTicket = a.client.send(await a.client.compose({ to: b.client.address, content: 'with the ticket', notify: false }), { method: 'opportunistic' });
  await withTicket.ready;
  assert.equal(withTicket.message.stamp.length, 16);
  await medium.advance(2);
  assert.equal(withTicket.state, 'delivered');
});

test("a send tells the stamps made for it: the recipient's before the message goes, then the propagation node's before its upload, made the same way in a line of their own; cancelling the upload stops that work (§8.3, §8.4)", async () => {
  const medium = new Medium();
  const asked = [];
  const nodeStamps = new StampMaker({ worker: () => null });
  const make = nodeStamps.make.bind(nodeStamps);
  nodeStamps.make = (material, cost, rounds) => {
    asked.push([cost, rounds]);
    return make(material, cost, rounds);
  };
  const a = await addClient(medium, 'alice', { nodeStamps });
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 9, flexibility: 2 });
  await introduce(a, b);
  for (const side of [a, b]) {
    await side.client.setPropagationNode(node.dest.hash);
    await side.endpoint.remember({ publicKey: node.identity.publicKey, name: 'lxmf.propagation' });
  }
  await node.announce();
  await medium.settle();
  await bobAsks(medium, b, 6);
  const outgoing = a.client.send(await a.client.compose({ to: b.client.address, content: 'through the node', notify: false }), { method: 'propagated' });
  const told = [];
  for (const event of ['stamping', 'stamped']) outgoing.on(event, (s) => told.push(`${event} ${s.for} ${s.cost}`));
  await medium.advance(10);
  assert.equal(outgoing.state, 'sent');
  assert.deepEqual(told, ['stamping recipient 6', 'stamped recipient 6', 'stamping node 7', 'stamped node 7'], "the node's at its cost less its flexibility, once the message has its own");
  assert.equal(outgoing.stamping, null);
  assert.deepEqual(asked, [[7, PROPAGATION_STAMP_ROUNDS]], "the node's stamp is made in its own line, over 1,000 rounds");
  assert.equal(node.uploads.length, 1);
  // A stamp the node asks that takes long: cancelling the upload stops its work, and nothing goes.
  node.stampCost = 40;
  node.flexibility = 0;
  await node.announce();
  await medium.settle();
  await bobAsks(medium, b, null);
  const dear = a.client.send(await a.client.compose({ to: b.client.address, content: 'the node asks too much', notify: false }), { method: 'propagated' });
  const dearTold = [];
  dear.on('stamping', (s) => dearTold.push(`${s.for} ${s.cost}`));
  // The medium cannot settle while that stamp is made, so it is waited for as it comes.
  for (let i = 0; i < 300 && !dear.stamping; i++) await realTime(10);
  assert.deepEqual({ cost: dear.stamping?.cost, for: dear.stamping?.for }, { cost: 40, for: 'node' }, 'its upload waits for the stamp the node asks');
  assert.equal(dear.cancel('not wanted any more'), true);
  await assert.rejects(dear.delivered, { code: 'cancelled' });
  assert.equal(dear.stamping, null);
  assert.equal(nodeStamps.pending, 0, 'its work stopped');
  assert.deepEqual(dearTold, ['node 40']);
  await medium.advance(3);
  assert.equal(node.uploads.length, 1, 'nothing was uploaded');
});

test('the speed of stamps here is measured once, and gives the average time for a cost (the estimate)', async () => {
  const page = new StampMaker({ worker: () => null });
  const measured = await page.measure({ ms: 100 });
  assert.ok(measured.triesPerSecond > 1000 && measured.workblockSeconds > 0);
  assert.equal(await page.measure(), measured, 'measured once');
  const at20 = await page.estimateSeconds(20);
  assert.ok(Math.abs(at20 - (2 ** 20 / measured.triesPerSecond + measured.workblockSeconds)) < 1e-9);
  assert.ok((await page.estimateSeconds(21)) - measured.workblockSeconds > 1.99 * (at20 - measured.workblockSeconds), 'each step of cost doubles the work');
  // In a worker of its own, which ends after it.
  const made = [];
  const inWorker = new StampMaker({ worker: () => { const w = new FakeWorker(); made.push(w); return w; } });
  const there = await inWorker.measure({ ms: 50 });
  assert.ok(there.triesPerSecond > 1000);
  assert.equal(made.length, 1);
  assert.equal(made[0].terminated, true);
});

test('cancelling the stamp being made starts the next one in line, which then goes (§8.4)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  await bobAsks(medium, b, 40);
  const dear = a.client.send(await a.client.compose({ to: b.client.address, content: 'too dear', notify: false }), { method: 'opportunistic' });
  // The medium cannot settle while that stamp is made, so the new cost is waited for as it arrives.
  await b.client.delivery.announce(msgpack.encode([null, 6, []]));
  for (let i = 0; i < 200 && a.client.costAskedBy(b.client.address) !== 6; i++) await realTime(10);
  assert.equal(a.client.costAskedBy(b.client.address), 6);
  const next = a.client.send(await a.client.compose({ to: b.client.address, content: 'next in line', notify: false }), { method: 'opportunistic' });
  assert.equal(dear.stamping?.cost, 40, 'each takes the cost known when it was sent');
  assert.equal(next.stamping?.cost, 6);
  assert.equal(next.state, 'stamping', 'waiting in line for its stamp, not sent');
  await realTime(300);
  assert.equal(a.client.stamps.pending, 2, 'the first is being made, the second waits behind it');
  assert.equal(next.state, 'stamping');
  assert.equal(dear.cancel('the user cancelled it'), true);
  assert.equal(dear.state, 'failed');
  await next.ready;
  assert.equal(next.message.stamp.length, 32, 'the next stamp was made');
  await medium.advance(3);
  assert.equal(next.state, 'delivered');
  assert.deepEqual(got.map((m) => new TextDecoder().decode(m.message.content)), ['next in line']);
  assert.equal(a.client.stamps.pending, 0);
});

test('two sends of one message share its stamp; a send told stamp: null goes with none; a message with its stamp goes as it is (§8.4)', async () => {
  const { medium, a, b } = await pair();
  await bobAsks(medium, b, 6);
  const message = await a.client.compose({ to: b.client.address, content: 'once', notify: false });
  const first = a.client.send(message, { method: 'opportunistic' });
  const second = a.client.send(message, { method: 'opportunistic' });
  assert.equal(a.client.stamps.pending, 1, 'one stamp for both');
  await Promise.all([first.ready, second.ready]);
  assert.equal(hex(first.message.stamp), hex(second.message.stamp));
  const none = a.client.send(await a.client.compose({ to: b.client.address, content: 'decided before', notify: false }), { method: 'opportunistic', stamp: null });
  assert.notEqual(none.state, 'stamping');
  await none.ready;
  assert.equal(none.message.stamp, null);
  const given = a.client.send(first.message, { method: 'opportunistic' });
  assert.notEqual(given.state, 'stamping');
  await given.ready;
  assert.equal(hex(given.message.stamp), hex(first.message.stamp));
  // One of two sends cancelled leaves the other's stamp to be made.
  const shared = await a.client.compose({ to: b.client.address, content: 'shared', notify: false });
  const kept = a.client.send(shared, { method: 'opportunistic' });
  const dropped = a.client.send(shared, { method: 'opportunistic' });
  dropped.cancel('one copy is not wanted');
  await kept.ready;
  assert.equal(kept.message.stamp.length, 32);
  await medium.advance(3);
});

test('the propagated copy carries the stamp: the node holds it, and the recipient reads it (§8.4, §6.3)', async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
  await introduce(a, b);
  for (const side of [a, b]) {
    await side.client.setPropagationNode(node.dest.hash);
    await side.endpoint.remember({ publicKey: node.identity.publicKey, name: 'lxmf.propagation' });
  }
  await bobAsks(medium, b, 6);
  const outgoing = a.client.send(await a.client.compose({ to: b.client.address, content: 'through the node', notify: false }), { method: 'propagated' });
  await medium.advance(10);
  assert.equal(outgoing.state, 'sent');
  const got = messagesOf(b.client);
  const run = b.client.fetch();
  await medium.advance(10);
  await run;
  assert.equal(got.length, 1);
  assert.equal(hex(got[0].message.stamp), hex(outgoing.message.stamp));
  assert.ok((await stampValue(await workblock(got[0].message.hash, MESSAGE_STAMP_ROUNDS), got[0].message.stamp)) >= 6);
});

// A stand-in for a Web Worker running stamp_worker.js.
class FakeWorker extends EventTarget {
  constructor({ answers = true, fails = false } = {}) {
    super();
    this.answers = answers;
    this.fails = fails;
    this.terminated = false;
    this.jobs = [];
    this._ended = new AbortController();
    this.posted = new Promise((resolve) => (this._posted = resolve)); // its first job
  }

  postMessage(data) {
    this.jobs.push(data);
    this._posted(data);
    if (data.measure) {
      queueMicrotask(() => this.dispatchEvent(Object.assign(new Event('message'), { data: { id: data.id, measured: { triesPerSecond: 900000, workblockSeconds: 0.09 } } })));
      return;
    }
    if (this.fails) {
      queueMicrotask(() => this.dispatchEvent(Object.assign(new Event('error'), { message: 'it did not load' })));
      return;
    }
    if (!this.answers) return;
    const tell = (reply) => {
      if (!this.terminated) this.dispatchEvent(Object.assign(new Event('message'), { data: { id: data.id, ...reply } }));
    };
    (async () => {
      let state = data.state;
      if (!state) {
        state = midstate(await workblock(data.material, data.rounds));
        if (data.share) tell({ state });
      }
      tell({ stamp: await findStampFrom(state, data.cost, { signal: this._ended.signal }) });
    })().catch(() => {}); // ended: its search stops at its next yield
  }

  terminate() {
    this.terminated = true;
    this._ended.abort();
  }
}

test('StampMaker: the work goes to the worker; a cancel ends the worker and the next stamp gets a new one; a worker that cannot run leaves the work to the page', async () => {
  const made = [];
  let next = () => new FakeWorker();
  const maker = new StampMaker({ worker: () => { const w = next(); made.push(w); return w; } });
  const material = new Uint8Array(32).fill(3);
  const stamp = await maker.make(material, 4, 8).done;
  assert.ok((await stampValue(await workblock(material, 8), stamp)) >= 4);
  assert.equal(made.length, 1);
  assert.equal(made[0].jobs[0].cost, 4);
  // A worker that never answers: the cancel ends it.
  next = () => new FakeWorker({ answers: false });
  const stuck = await maker.make(material, 4, 8).done.catch((e) => e);
  void stuck;
  assert.equal(made.length, 1, 'the same worker takes the next job');
  made[0].answers = false;
  const waiting = maker.make(material, 4, 8);
  await realTime(20);
  assert.equal(waiting.cancel('not wanted'), true);
  await assert.rejects(waiting.done, { code: 'cancelled' });
  assert.equal(made[0].terminated, true, 'the worker was ended');
  next = () => new FakeWorker();
  const after = await maker.make(material, 4, 8).done;
  assert.equal(after.length, 32);
  assert.equal(made.length, 2, 'a new worker for the next stamp');
  // A worker that cannot run: this stamp and the later ones are made on the page.
  const lines = [];
  const page = new StampMaker({ worker: () => new FakeWorker({ fails: true }), log: (level, line) => lines.push(line) });
  assert.equal((await page.make(material, 4, 8).done).length, 32);
  assert.ok(lines.some((l) => /made on the page/.test(l)));
  assert.equal((await page.make(material, 4, 8).done).length, 32);
  // Queued stamps go in order, and a cancelled one waiting never starts.
  const order = [];
  const slow = new StampMaker({ worker: () => null });
  const one = slow.make(material, 6, 8);
  const two = slow.make(material, 6, 8);
  const three = slow.make(material, 6, 8);
  one.done.then(() => order.push(1));
  two.done.then(() => order.push(2), () => order.push('2 cancelled'));
  three.done.then(() => order.push(3));
  two.cancel('not wanted');
  await Promise.allSettled([one.done, two.done, three.done]);
  assert.deepEqual(order, ['2 cancelled', 1, 3]);
});

test('StampMaker: a long search is spread over the workers: the first makes the workblock and sends its state, the others search with it; the first stamp found is given, the other workers end, and the one that found it takes the next job', async () => {
  const made = [];
  const maker = new StampMaker({ worker: () => { const w = new FakeWorker(); made.push(w); return w; }, workers: 3, spreadFrom: 6 });
  const material = new Uint8Array(32).fill(5);
  const stamp = await maker.make(material, 8, 8).done;
  assert.ok((await stampValue(await workblock(material, 8), stamp)) >= 8);
  assert.equal(made.length, 3, 'the first worker and two more');
  const first = made[0].jobs[0];
  assert.equal(first.share, true);
  assert.equal(first.material, material);
  const state = midstate(await workblock(material, 8));
  for (const helper of made.slice(1)) assert.deepEqual(helper.jobs, [{ id: first.id, state, cost: 8 }], 'the state, not the material');
  const left = made.filter((w) => !w.terminated);
  assert.equal(left.length, 1, 'the other two ended');
  // Below spreadFrom, the search stays on the one worker left.
  assert.equal((await maker.make(material, 4, 8).done).length, 32);
  assert.equal(made.length, 3, 'no new worker');
  assert.equal(left[0].jobs.at(-1).cost, 4);
  assert.equal(left[0].jobs.at(-1).share, undefined);
  // Cancelled while spread: every worker at it ends.
  const searching = maker.make(material, 40, 8);
  try {
    await searching.started;
    assert.equal(made.length, 5, 'two new helpers');
    await Promise.all(made.slice(3).map((w) => w.posted));
  } finally {
    assert.equal(searching.cancel('not wanted'), true);
  }
  await assert.rejects(searching.done, { code: 'cancelled' });
  assert.ok(made.every((w) => w.terminated), 'all ended');
  // A helper that cannot run is left out, and the others make the stamp.
  const lines = [];
  let count = 0;
  const some = new StampMaker({ worker: () => new FakeWorker({ fails: count++ === 1 }), workers: 3, spreadFrom: 6, log: (level, line) => lines.push(line) });
  assert.ok((await stampValue(await workblock(material, 8), await some.make(material, 8, 8).done)) >= 8);
  assert.ok(lines.some((l) => /a stamp worker failed \(it did not load\): the others go on/.test(l)));
});

test("StampMaker: the estimate for a spread search is at all the workers' rate, measured in them at once; a shorter one's at one worker's", async () => {
  const made = [];
  const maker = new StampMaker({ worker: () => { const w = new FakeWorker(); made.push(w); return w; }, workers: 3, spreadFrom: 6 });
  assert.ok(Math.abs((await maker.estimateSeconds(20)) - (2 ** 20 / (3 * 900000) + 0.09)) < 1e-9);
  assert.equal(made.filter((w) => w.jobs[0]?.measure).length, 3, 'three measured at once');
  assert.ok(Math.abs((await maker.estimateSeconds(5)) - (2 ** 5 / 900000 + 0.09)) < 1e-9);
  assert.equal(made.filter((w) => w.jobs[0]?.measure).length, 4, 'and one alone');
  assert.ok(made.filter((w) => w.jobs[0]?.measure).every((w) => w.terminated), 'each ended after it');
});

test('on a thread it shares, the search works in slices of about sliceMs and lets the thread\'s other work run between them; a cancel stops it at the next (DESIGN_PRINCIPLES §6)', async () => {
  // Until 2026-11-30 it yielded every 4,096 tries on a timer: in Chrome's
  // shared worker, where the session makes its stamps (it cannot start a
  // worker there), that left it idle most of the time, about 40% of a core.
  const block = await workblock(new Uint8Array(32).fill(1), 2);
  const abort = new AbortController();
  const searching = findStamp(block, 250, { sliceMs: 20, signal: abort.signal });
  const turns = [];
  for (let i = 0; i < 5; i++) {
    await new Promise((resolve) => setTimeout(() => {
      turns.push(performance.now());
      resolve();
    }, 0));
  }
  abort.abort();
  await assert.rejects(searching, (error) => error.code === 'cancelled');
  assert.equal(turns.length, 5, 'other work ran while the search went on');
  for (let i = 1; i < turns.length; i++) {
    const gap = turns[i] - turns[i - 1];
    assert.ok(gap >= 15, `the search had its slice between two turns (${gap.toFixed(1)} ms)`);
  }
});

test('StampMaker: `started` gives when a stamp\'s work starts, the stamp before it in line made first; one cancelled while it waits never starts (§8.5)', async () => {
  const maker = new StampMaker({ worker: () => null });
  const material = new Uint8Array(32).fill(5);
  const first = maker.make(material, 8, 8);
  const second = maker.make(material, 8, 8);
  const third = maker.make(material, 8, 8);
  const events = [];
  first.done.then(() => events.push('first made'));
  second.started.then(() => events.push('second started'));
  const firstStarted = await first.started;
  assert.ok(Math.abs(firstStarted - Date.now()) < 5000, 'a time, in ms since the epoch');
  third.cancel('not wanted');
  await assert.rejects(third.started, { code: 'cancelled' });
  const secondStarted = await second.started;
  assert.deepEqual(events, ['first made', 'second started'], 'the second starts once the first is made');
  assert.ok(secondStarted >= firstStarted);
  await second.done;
});

test("a send tells when its stamp's work starts: stamp-started after stamping, with `started` on the same object; a stamp waiting its turn starts once the one before it is made (§8.5)", async () => {
  const { medium, a, b } = await pair();
  await bobAsks(medium, b, 8);
  const first = await a.client.compose({ to: b.client.address, content: 'first in line', notify: false });
  const second = await a.client.compose({ to: b.client.address, content: 'second in line', notify: false });
  // Sent, and listened to, in one turn: what a send tells comes after it.
  const one = a.client.send(first, { method: 'opportunistic' });
  const two = a.client.send(second, { method: 'opportunistic' });
  const seen = [];
  for (const [name, o] of [['one', one], ['two', two]]) {
    o.on('stamping', (s) => seen.push(`${name} stamping${s.started ? ' (started)' : ''}`));
    o.on('stamp-started', (s) => seen.push(`${name} started ${typeof s.started}`));
    o.on('stamped', () => seen.push(`${name} stamped`));
  }
  await Promise.all([one.ready, two.ready]);
  const at = (event) => {
    const i = seen.indexOf(event);
    assert.ok(i >= 0, `${event}, in ${JSON.stringify(seen)}`);
    return i;
  };
  assert.equal(seen.length, 6, JSON.stringify(seen));
  assert.ok(at('one stamping') < at('one started number') && at('one started number') < at('one stamped'), 'the first: asked for, started, made');
  assert.ok(at('two stamping') < at('two started number') && at('two started number') < at('two stamped'), 'the second: asked for, started, made');
  assert.ok(at('one stamped') < at('two started number'), "the second's work starts once the first is made");
  await medium.advance(3);
  assert.ok([one, two].every((o) => o.state === 'delivered'));
});
