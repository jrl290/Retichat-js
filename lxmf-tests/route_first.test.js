// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// A route first (LXMF_BEHAVIOUR.md §6.4, Our rule): when no announce of the
// recipient came in the last 60 minutes and no link to it is up, its path is
// asked for, and the direct attempt goes when its announce arrives. Clients
// and a propagation node meet on a medium in memory, on virtual time. Nothing
// on the medium answers a path request: each test says when an announce comes.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { bytes, msgpack } from '../lib/reticulum/index.js';
import { Context, DestinationType, PacketType, decodePacket } from '../lib/reticulum/packet.js';
import { distroAppData } from '../lib/lxmf/announce_data.js';
import { Field } from '../lib/lxmf/fields.js';
import { MESSAGE_STAMP_ROUNDS, stampValue, workblock } from '../lib/lxmf/stamps.js';
import { Medium, addClient, addNode, hearDelivery } from './helpers.js';

const text = (n) => 'a'.repeat(n);
const isPathRequest = (packet) => packet.packetType === PacketType.DATA && packet.destinationType === DestinationType.PLAIN;

/**
 * Alice, who has Bob's key and never heard him announce (as from a QR code or
 * a group's invite), Bob, and with `withNode` a propagation node of Alice's.
 */
async function keyOnly({ withNode = false } = {}) {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  await a.endpoint.remember({ publicKey: b.identity.publicKey, name: 'lxmf.delivery' });
  const node = withNode ? await addNode(medium, { stampCost: 1, flexibility: 0 }) : null;
  if (node) {
    await a.client.setPropagationNode(node.dest.hash);
    await a.endpoint.remember({ publicKey: node.identity.publicKey, name: 'lxmf.propagation' });
  }
  const got = [];
  b.client.on('message', ({ message }) => got.push(message.text));
  const sent = () => a.sent.map((raw) => decodePacket(raw));
  return {
    medium, a, b, node, got,
    /** How often Alice asked for Bob's path. */
    asked: () => sent().filter((p) => isPathRequest(p) && bytes.toHex(p.data.subarray(0, 16)) === b.client.addressHex).length,
    /** Everything else that left Alice, as packet types. */
    others: () => sent().filter((p) => !isPathRequest(p)).map((p) => p.packetType),
    send: async (content = 'hello', options = {}) => a.client.send(await a.client.compose({ to: b.client.address, content, notify: false }), options),
  };
}

/** The app_data of a delivery announce that asks for a stamp worth `cost` (§4.1). */
const asksFor = (cost) => msgpack.encode([null, cost, []]);

/** Lets the medium go on until `done()`: work on a stamp takes real time. */
async function until(done, medium) {
  for (let i = 0; i < 2000 && !done(); i++) {
    await new Promise((resolve) => setTimeout(resolve, 5));
    await medium.settle();
  }
}

/** What became of a send that failed: its error's code. */
const codeOf = (outgoing) => outgoing.error?.code ?? null;

/** Loses Bob's proofs of what he receives (a medium's `drop`), not those that bring a link up. */
const loseHisProofs = (side, raw) => {
  const { packetType, context } = decodePacket(raw);
  return side.name === 'bob' && packetType === PacketType.PROOF && context !== Context.LINK_REQUEST_PROOF;
};

test('an announce of the recipient less than 60 minutes ago: the message goes at once and nothing is asked; an older one is asked for', async () => {
  const { medium, a, b, asked, send } = await keyOnly();
  await b.client.announce();
  await medium.advance(60 * 60 - 1);
  for (const [content, method] of [['hello', 'auto'], [text(5000), 'auto'], ['hello again', 'opportunistic']]) {
    const outgoing = await send(content, { method });
    await medium.settle();
    assert.equal(outgoing.state, 'delivered', method);
  }
  assert.equal(asked(), 0);
  await a.client.closeLinkTo(b.client.address); // the one the long message went over
  await medium.advance(1);
  const late = await send('an hour later');
  await medium.settle();
  assert.equal(late.state, 'queued');
  assert.equal(asked(), 1);
  // That hour starts again with each announce.
  await b.client.announce();
  await medium.settle();
  assert.equal(late.state, 'delivered');
  await medium.advance(60 * 60 - 1);
  const next = await send('and nearly another');
  await medium.settle();
  assert.equal(next.state, 'delivered');
  assert.equal(asked(), 1);
});

test('a link to the recipient is up: nothing is asked, however long ago it announced', async () => {
  const { medium, a, b, asked, send } = await keyOnly();
  await b.client.announce();
  await medium.settle();
  const link = a.client.linkTo(b.client.address);
  await medium.advance(2 * 60 * 60);
  assert.equal((await link).isUp, true);
  for (const method of ['direct', 'opportunistic']) {
    const outgoing = await send(method, { method });
    await medium.settle();
    assert.equal(outgoing.state, 'delivered', method);
  }
  assert.equal(asked(), 0);
  await a.client.closeLinkTo(b.client.address);
  await medium.settle();
  a.client._links.set(b.client.addressHex, { isUp: false }); // one still being opened
  const unlinked = await send('the link is gone', { method: 'direct' });
  await medium.settle();
  assert.equal(unlinked.state, 'queued');
  assert.equal(asked(), 1);
});

test("otherwise the recipient's path is asked for, nothing of the message goes, and the direct attempt goes when its announce arrives", async () => {
  for (const [method, size, how] of [['auto', 5, 'opportunistic'], ['auto', 300, 'direct'], ['auto', 5000, 'direct'], ['opportunistic', 5, 'opportunistic'], ['direct', 5, 'direct']]) {
    const { medium, b, got, asked, others, send } = await keyOnly();
    const outgoing = await send(text(size), { method });
    await medium.advance(14);
    assert.equal(outgoing.state, 'queued', method);
    assert.equal(asked(), 1);
    assert.deepEqual([others(), outgoing.went], [[], []], 'nothing but the path request left');
    // Someone else's announce is not the recipient's.
    const carol = await addClient(medium, 'carol');
    await carol.client.announce();
    await medium.settle();
    assert.equal(outgoing.state, 'queued', method);
    await b.client.announce();
    await medium.settle();
    assert.equal(outgoing.state, 'delivered', method);
    assert.deepEqual(outgoing.went, [how]);
    assert.deepEqual(got, [text(size)]);
    assert.equal(asked(), 1);
  }
});

test('a message that takes a stamp gets it first (§8.4), and then waits for a route', async () => {
  const { medium, a, b, got, asked, send } = await keyOnly();
  a.client.stampCosts[b.client.addressHex] = { cost: 2, at: medium.clock.now() }; // kept from an earlier session
  const outgoing = await send();
  assert.equal(asked(), 0);
  assert.ok((await outgoing.ready).stamp);
  await medium.settle();
  assert.deepEqual([outgoing.state, asked()], ['queued', 1]);
  await b.client.announce();
  await medium.settle();
  assert.deepEqual([outgoing.state, got], ['delivered', ['hello']]);
});

test('a recipient never heard asks for a stamp in the announce that brings its route: the message gets it before it goes, and it counts in the method (§8.4)', async () => {
  for (const [method, size, how] of [['auto', 5, 'opportunistic'], ['auto', 270, 'direct'], ['opportunistic', 5, 'opportunistic'], ['opportunistic', 270, 'direct'], ['direct', 5, 'direct']]) {
    const { medium, b, others, send } = await keyOnly();
    const read = [];
    b.client.on('message', ({ message }) => read.push(message));
    const outgoing = await send(text(size), { method });
    const stamps = [];
    outgoing.on('stamped', (made) => stamps.push([made.cost, made.for]));
    assert.equal((await outgoing.ready).stamp, null, 'what he asks is not known yet');
    await medium.advance(3);
    assert.deepEqual([outgoing.state, others()], ['queued', []]);
    await b.client.delivery.announce(asksFor(8));
    await until(() => outgoing.done, medium);
    assert.deepEqual([outgoing.state, outgoing.went, stamps], ['delivered', [how], [[8, 'recipient']]], `${method}, ${size} bytes`);
    assert.ok((await stampValue(await workblock(read[0].hash, MESSAGE_STAMP_ROUNDS), read[0].stamp)) >= 8, 'worth what he asks');
    assert.equal(read[0].hashHex, outgoing.message.hashHex);
  }
});

test('a stamp asked for with the route and above the highest set is not made: the message fails, and no copy of it goes (§8.4)', async () => {
  const { medium, a, b, node, others, send } = await keyOnly({ withNode: true });
  a.client.maxStampCost = 7;
  const outgoing = await send('too dear');
  await medium.advance(3);
  await b.client.delivery.announce(asksFor(8));
  await medium.advance(10);
  assert.deepEqual([outgoing.state, codeOf(outgoing), outgoing.stampCostAsked], ['failed', 'stamp-cost', 8]);
  assert.deepEqual([outgoing.went, others(), node.uploads.length], [[], [], 0]);
});

test('the waits of §6.3 run from when the send starts: the propagated copy goes after the same 5 s, or 1 s, and not before', async () => {
  for (const [unreachable, wait] of [[false, 5], [true, 1]]) {
    const { medium, node, others, send } = await keyOnly({ withNode: true });
    const outgoing = await send('nobody answers for him', { unreachable });
    await medium.advance(wait - 0.1);
    assert.deepEqual([outgoing.methods, outgoing.state, others()], [[], 'queued', []], `not before ${wait} s`);
    await medium.advance(0.2);
    assert.deepEqual([outgoing.methods, outgoing.state, node.uploads.length], [['propagated'], 'sent', 1], `after ${wait} s`);
  }
  // A route that comes meanwhile starts no wait of its own.
  const { medium, b, node, send } = await keyOnly({ withNode: true });
  const outgoing = await send('his proof is lost');
  await medium.advance(3);
  medium.drop = loseHisProofs;
  await b.client.announce();
  await medium.advance(1.9);
  assert.deepEqual(outgoing.methods, ['opportunistic']);
  await medium.advance(0.2);
  assert.deepEqual([outgoing.methods, node.uploads.length], [['opportunistic', 'propagated'], 1]);
});

test('an announce within 15 s still starts the direct attempt of a message whose propagated copy went', async () => {
  for (const [size, drop, how, state] of [
    [5, null, 'opportunistic', 'delivered'],
    [5000, null, 'direct', 'delivered'],
    [5, loseHisProofs, 'opportunistic', 'sent'],
    [300, loseHisProofs, 'direct', 'sent'],
  ]) {
    const { medium, b, node, got, asked, send } = await keyOnly({ withNode: true });
    const outgoing = await send(text(size));
    await medium.advance(8);
    assert.deepEqual([outgoing.state, outgoing.methods], ['sent', ['propagated']]);
    medium.drop = drop;
    await b.client.announce();
    await medium.settle();
    assert.deepEqual([outgoing.state, outgoing.methods, got], [state, ['propagated', how], [text(size)]]);
    await medium.advance(20);
    assert.deepEqual([outgoing.state, asked(), node.uploads.length], [state, 1, 1], 'one request and one copy in all');
  }
});

test('no announce within 15 s: the direct attempt has failed, which fails the message when no propagation node is set', async () => {
  for (const method of ['auto', 'opportunistic', 'direct']) {
    const { medium, b, got, others, send } = await keyOnly();
    const outgoing = await send('hello', { method });
    await medium.advance(14.9);
    assert.equal(outgoing.state, 'queued', method);
    await medium.advance(0.2);
    assert.deepEqual([outgoing.state, codeOf(outgoing)], ['failed', 'no-route'], method);
    // An announce after that sends nothing.
    await b.client.announce();
    await medium.advance(1);
    assert.deepEqual([others(), got], [[], []], method);
  }
  // With a node its copy stands, and an announce after the 15 s starts nothing either.
  const { medium, b, got, send } = await keyOnly({ withNode: true });
  const outgoing = await send();
  await medium.advance(15.1);
  await b.client.announce();
  await medium.advance(1);
  assert.deepEqual([outgoing.state, outgoing.methods, got], ['sent', ['propagated'], []]);
});

test('messages that wait for one recipient share one request; a later one asks again once the 15 s are over', async () => {
  const { medium, b, got, asked, send } = await keyOnly();
  const first = [];
  for (let i = 0; i < 10; i++) {
    first.push(await send(`message ${i}`, { method: i % 2 ? 'auto' : 'opportunistic' }));
    await medium.advance(1);
  }
  assert.equal(asked(), 1);
  // All of them fail at the end of the one wait, 15 s after its request.
  await medium.advance(4.9);
  assert.ok(first.every((o) => o.state === 'queued'));
  await medium.advance(0.2);
  assert.deepEqual(first.map(codeOf), first.map(() => 'no-route'));
  const later = [await send('later'), await send(text(5000)), await send('last', { method: 'direct' })];
  await medium.settle();
  assert.equal(asked(), 2);
  await b.client.announce();
  await medium.settle();
  assert.deepEqual(later.map((o) => o.state), ['delivered', 'delivered', 'delivered']);
  assert.deepEqual([...got].sort(), [text(5000), 'last', 'later'].sort());
  assert.equal(asked(), 2);
});

test('a message to a Distro Address goes only through the node and asks nothing', async () => {
  const { medium, b, node, asked, send } = await keyOnly({ withNode: true });
  // Bob's key was held before his address became a Distro Address: the announce that comes says so.
  const waiting = await send('it waits for a route');
  const plain = await send('asked to go directly', { method: 'opportunistic' });
  await medium.advance(2);
  assert.deepEqual([waiting.state, asked()], ['queued', 1]);
  await b.client.delivery.announce(distroAppData(null));
  await medium.settle();
  assert.deepEqual([waiting.state, waiting.methods], ['sent', ['propagated']]);
  assert.deepEqual([plain.state, codeOf(plain), plain.went], ['failed', 'refused', []]);
  // Known by now: it goes at once, however old the announce that said so.
  await medium.advance(2 * 60 * 60);
  const known = await send('for the distro');
  await medium.settle();
  assert.deepEqual([known.state, known.methods], ['sent', ['propagated']]);
  assert.deepEqual([node.uploads.length, asked()], [2, 1]);
});

test('a message delivered or cancelled while it waits for a route does not go directly', async () => {
  // The application may send one message twice: directly, then its propagated copy.
  const { medium, a, b, got, send } = await keyOnly({ withNode: true });
  await hearDelivery(b.endpoint, a.identity);
  const message = await a.client.compose({ to: b.client.address, content: 'by two ways' });
  const direct = a.client.send(message, { method: 'opportunistic' });
  await medium.advance(5);
  const copy = a.client.send(message, { method: 'propagated' });
  await medium.settle();
  assert.deepEqual([direct.state, copy.state], ['queued', 'sent']);
  // Bob fetched the copy, and his client says so (§9).
  const notifications = [];
  a.client.on('notification', (n) => notifications.push(n.outgoing));
  b.client.send(await b.client.compose({ to: a.client.address, content: '', fields: new Map([[Field.TICKET, message.fields.get(Field.TICKET)]]), notify: false }), { method: 'opportunistic' });
  await medium.settle();
  assert.deepEqual([direct.state, direct.deliveredBy, copy.state, copy.deliveredBy], ['delivered', 'notification', 'delivered', 'notification']);
  assert.deepEqual(notifications, [copy], 'told once, with the newest send');
  // Cancelled before its copy is due, and while the copy's stamp is made.
  const early = await send('cancelled');
  const late = await send('cancelled later');
  late.on('stamping', () => assert.equal(late.cancel('the user cancelled it'), true));
  await medium.advance(4);
  assert.equal(early.cancel('the user cancelled it'), true);
  assert.deepEqual([early.state, late.state], ['failed', 'queued']);
  await medium.advance(2);
  assert.equal(late.state, 'failed');
  await b.client.announce();
  await medium.advance(1);
  assert.deepEqual([codeOf(early), codeOf(late)], ['cancelled', 'cancelled']);
  assert.deepEqual([direct.went, early.went, late.went, got], [[], [], [], []]);
});

test('linkTo asks for a route first too', async () => {
  const { medium, a, b, asked, others } = await keyOnly();
  const link = a.client.linkTo(b.client.address);
  await medium.advance(2);
  assert.deepEqual([asked(), others()], [1, []]);
  await b.client.announce();
  await medium.settle();
  assert.equal((await link).isUp, true);
  const stranger = await keyOnly();
  const failed = assert.rejects(stranger.a.client.linkTo(stranger.b.client.address), { code: 'no-route' });
  await stranger.medium.advance(15.1);
  await failed;
});

test('a path request that cannot go fails the direct attempt at once, and so does a message that cannot go once its route is known', async () => {
  for (const downFrom of ['the request', 'the message']) {
    const { medium, a, b, send } = await keyOnly();
    const exchangeDown = () => {
      a.endpoint.interface.send = () => {
        throw new Error('the exchange is down');
      };
    };
    if (downFrom === 'the request') exchangeDown();
    const outgoing = await send();
    await medium.settle();
    if (downFrom === 'the message') {
      assert.equal(outgoing.state, 'queued');
      exchangeDown();
      await b.client.announce();
      await medium.settle();
    }
    assert.deepEqual([outgoing.state, codeOf(outgoing)], ['failed', 'no-interface'], downFrom);
  }
});

test('a recipient whose key is not known: the send fails at once and nothing is asked', async () => {
  const { medium, a } = await keyOnly();
  const stranger = await addClient(medium, 'carol');
  const outgoing = a.client.send(await a.client.compose({ to: stranger.client.address, content: 'who?', notify: false }));
  await medium.settle();
  assert.deepEqual([outgoing.state, codeOf(outgoing), a.sent.length], ['failed', 'unknown-destination', 0]);
});
