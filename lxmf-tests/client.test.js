// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The rules of LXMF_BEHAVIOUR.md that the vectors do not pin: how the web
// client sends and chooses, the privacy filter first, proofs, tickets, the
// seen hashes, delivery notifications, the delivery limit, uploads and their
// stamps, and `/get`. Clients and a propagation node meet on a medium in
// memory, on virtual time.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { msgpack, bytes } from '../lib/reticulum/index.js';
import { Context, decodePacket } from '../lib/reticulum/packet.js';
import { Emitter } from '../lib/reticulum/emitter.js';
import { packMessage, readMessage } from '../lib/lxmf/message.js';
import { readDeliveryAppData, distroAppData } from '../lib/lxmf/announce_data.js';
import { Field } from '../lib/lxmf/fields.js';
import { checkPayload, PayloadRefused } from '../lib/lxmf/payload.js';
import { stampCostFor } from '../lib/lxmf/propagation.js';
import { Medium, addClient, addNode, introduce } from './helpers.js';

const text = (n, c = 'a') => c.repeat(n);
const contexts = (side) => side.sent.map((raw) => decodePacket(raw)).filter(Boolean).map((p) => [p.packetType, p.context]);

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

test('the web client announces [name or nil, nil, []] (§4.1)', async () => {
  const { medium, a, b } = await pair();
  const heard = [];
  b.endpoint.on('announce', (x) => heard.push(x));
  await a.client.announce();
  a.client.displayName = 'Alice';
  await a.client.announce();
  await medium.settle();
  assert.equal(bytes.toHex(heard[0].appData), '93c0c090');
  assert.equal(bytes.toHex(heard[1].appData), '93c405416c696365c090');
  for (const h of heard) assert.equal(readDeliveryAppData(h.appData).compression, false, 'no stock sender compresses for it');
  assert.ok(heard[1].ratchet, 'its lxmf.delivery has ratchets');
});

test('it announces each time the exchange registers, then every 300 s while up (Our rule §4.1)', async () => {
  const { medium, a } = await pair();
  const iface = new Emitter();
  iface.isUp = false;
  a.client.announceWith(iface);
  const announces = () => contexts(a).filter(([type]) => type === 1).length;
  iface.isUp = true;
  iface.emit('registered');
  iface.emit('up');
  await medium.settle();
  assert.equal(announces(), 1);
  await medium.advance(299);
  assert.equal(announces(), 1);
  await medium.advance(2);
  assert.equal(announces(), 2);
  iface.isUp = false;
  iface.emit('down');
  await medium.advance(900);
  assert.equal(announces(), 2, 'none while the exchange is down');
  iface.isUp = true;
  iface.emit('registered');
  await medium.settle();
  assert.equal(announces(), 3);
});

test('a message goes opportunistically up to 295 bytes, as a link packet up to 319, then as a Resource; each is proved (§6)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  const sizes = [295, 300, 319, 320, 5000];
  const sent = [];
  for (const size of sizes) {
    const message = await a.client.compose({ to: b.client.address, content: text(size), notify: false });
    assert.equal(message.contentSize, size);
    sent.push(a.client.send(message));
    await medium.advance(1);
  }
  await medium.advance(5);
  assert.deepEqual(sent.map((s) => s.message.representation), ['opportunistic', 'packet', 'packet', 'resource', 'resource']);
  assert.deepEqual(sent.map((s) => s.state), ['delivered', 'delivered', 'delivered', 'delivered', 'delivered']);
  assert.deepEqual(sent.map((s) => s.deliveredBy), ['opportunistic', 'direct', 'direct', 'direct', 'direct']);
  assert.deepEqual(got.map((m) => m.message.content.length), sizes);
  assert.ok(got.every((m) => m.validity === 'validated'));
  assert.deepEqual(got.map((m) => m.method), ['opportunistic', 'direct', 'direct', 'direct', 'direct']);
});

test('the privacy filter comes first: a dropped message is not read, proved, remembered or kept (Our rule §7.4)', async () => {
  const asked = [];
  const { medium, a, b } = await pair({ bob: { filter: (x) => (asked.push(x.sourceHex), false) } });
  const got = messagesOf(b.client);
  const message = await a.client.compose({ to: b.client.address, content: 'hello', fields: new Map([[Field.TICKET, [2000000000, new Uint8Array(16).fill(1)]]]), notify: false });
  const outgoing = a.client.send(message, { method: 'opportunistic' });
  await medium.advance(2);
  assert.deepEqual(asked, [a.client.addressHex]);
  assert.equal(got.length, 0);
  assert.equal(outgoing.state, 'sending', 'never proved');
  assert.equal(b.client.seen.has(message.hashHex), false);
  assert.equal(b.client.ticketFor(a.client.address), null);
});

test('a message the filter lets in only as a Group message is not proved when unreadable; one kept for its source is (§7.4)', async () => {
  for (const [kept, proved] of [['source', true], ['group', false]]) {
    const { medium, a, b } = await pair({ bob: { filter: () => kept } });
    // A packet whose plaintext is not a message: the source, a signature, then a payload that is no array.
    const plaintext = bytes.concat(a.client.address, new Uint8Array(64), msgpack.encode('not a message'));
    const sentPacket = await a.endpoint.send(b.client.address, plaintext);
    await medium.advance(1);
    assert.equal(sentPacket.state === 'proved', proved, kept);
  }
});

test('the application may refuse a message before its proof (§7.4)', async () => {
  const { medium, a, b } = await pair({ bob: { accept: ({ message }) => message.text !== 'refuse me' } });
  const got = messagesOf(b.client);
  const refused = a.client.send(await a.client.compose({ to: b.client.address, content: 'refuse me', notify: false }), { method: 'opportunistic' });
  const taken = a.client.send(await a.client.compose({ to: b.client.address, content: 'take me', notify: false }), { method: 'opportunistic' });
  await medium.advance(2);
  assert.equal(refused.state, 'sending');
  assert.equal(taken.state, 'delivered');
  assert.deepEqual(got.map((m) => m.message.text), ['take me']);
});

test('a message seen before is proved again but kept once (§7.4)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  const message = await a.client.compose({ to: b.client.address, content: 'twice', notify: false });
  const first = a.client.send(message, { method: 'opportunistic' });
  const second = a.client.send(message, { method: 'direct' });
  await medium.advance(3);
  assert.equal(first.state, 'delivered');
  assert.equal(second.state, 'delivered');
  assert.equal(got.length, 1);
});

test('the ticket of a validated message is remembered, the newest per source, until it expires (§8.2)', async () => {
  const { medium, a, b } = await pair();
  const now = medium.clock.now();
  const ticket = (expires, fill) => new Map([[Field.TICKET, [expires, new Uint8Array(16).fill(fill)]]]);
  a.client.send(await a.client.compose({ to: b.client.address, content: 'one', fields: ticket(now + 1000, 1), notify: false }), { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(bytes.toHex(b.client.ticketFor(a.client.address).ticket), '01'.repeat(16));
  a.client.send(await a.client.compose({ to: b.client.address, content: 'two', fields: ticket(now + 2000, 2), notify: false }), { method: 'opportunistic' });
  a.client.send(await a.client.compose({ to: b.client.address, content: 'old', fields: ticket(now - 1, 3), notify: false }), { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(bytes.toHex(b.client.ticketFor(a.client.address).ticket), '02'.repeat(16), 'the newest, and not an expired one');
  // From a source whose key is not known: not validated, so no ticket.
  b.endpoint.forget(a.client.address);
  const c = await packMessage({ source: a.identity, destinationHash: b.client.address, sourceHash: a.client.address, timestamp: now, content: 'unknown', fields: ticket(now + 3000, 4) });
  await a.endpoint.send(b.client.address, c.withoutDestination);
  await medium.advance(1);
  assert.equal(bytes.toHex(b.client.ticketFor(a.client.address).ticket), '02'.repeat(16));
});

test('a delivery notification marks the message delivered and is never shown (Our rule §9)', async () => {
  // Bob refuses the message itself, so no proof comes; his notification marks it.
  const { medium, a, b } = await pair({ bob: { accept: ({ message }) => message.text !== 'notify me' } });
  const gotA = messagesOf(a.client);
  const notifications = [];
  a.client.on('notification', (n) => notifications.push(n));
  const message = await a.client.compose({ to: b.client.address, content: 'notify me' });
  const ticket = message.fields.get(Field.TICKET);
  assert.match(ticket, /^[0-9a-f]{16}$/, 'a str of 16 lower-case hex characters');
  const outgoing = a.client.send(message, { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(outgoing.state, 'sending');
  // A notification: no content, no attachment, the ticket back (here as the 8 bytes in bin).
  const notification = await b.client.compose({ to: a.client.address, content: '', fields: new Map([[Field.TICKET, bytes.fromHex(ticket)]]), notify: false });
  b.client.send(notification, { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(outgoing.state, 'delivered');
  assert.equal(outgoing.deliveredBy, 'notification');
  assert.equal(gotA.length, 0, 'never shown as a message');
  assert.equal(notifications.length, 1);
  // A message with an attachment is a message, whatever its ticket says.
  const withAttachment = await b.client.compose({ to: a.client.address, content: '', fields: new Map([[Field.TICKET, ticket], [Field.IMAGE, ['webp', new Uint8Array(1)]]]), notify: false });
  b.client.send(withAttachment, { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(gotA.length, 1);
});

test('a message Resource over 1,000,000 bytes is refused at its advertisement (§7.2)', async () => {
  const { medium, a, b } = await pair();
  const link = a.endpoint.openLink(b.client.address);
  await medium.advance(1);
  const big = link.sendResource(new Uint8Array(1000001));
  const ok = link.sendResource(new Uint8Array(4000));
  await medium.advance(5);
  await assert.rejects(big.done, { code: 'rejected' });
  await ok.done;
});

test('a payload that repeats a key, keys a map, or nests too deep is refused whole (Our rule §2)', async () => {
  const map = (entries) => {
    const parts = entries.map(([k, v]) => bytes.concat(msgpack.encode(k), msgpack.encode(v)));
    return bytes.concat(Uint8Array.of(0x80 | entries.length), ...parts);
  };
  const payload = (fields) => bytes.concat(Uint8Array.of(0x94), msgpack.encode(msgpack.float64(1)), msgpack.encode(new Uint8Array(0)), msgpack.encode(new Uint8Array(0)), fields);
  assert.throws(() => checkPayload(payload(map([[1, 'a'], [1, 'b']]))), PayloadRefused);
  assert.throws(() => checkPayload(payload(map([[1, 'a'], [true, 'b']]))), PayloadRefused, 'true and 1 are one key');
  assert.throws(() => checkPayload(payload(bytes.concat(Uint8Array.of(0x82, 0x01, 0xa1, 0x61, 0xcb), new Uint8Array(new Float64Array([1]).buffer).reverse(), Uint8Array.of(0xa1, 0x62)))), PayloadRefused, '1.0 and 1 are one key');
  checkPayload(payload(map([['k', 'a'], [bytes.utf8('k'), 'b']]))); // a str never equals a bin
  assert.throws(() => checkPayload(payload(bytes.concat(Uint8Array.of(0x81, 0x80, 0x01)))), PayloadRefused, 'a map as a key');
  assert.throws(() => checkPayload(payload(bytes.concat(Uint8Array.of(0x81, 0x91, 0x80, 0x01)))), PayloadRefused, 'an array holding a map as a key');
  const nest = (n) => bytes.concat(new Uint8Array(n).fill(0x91), Uint8Array.of(0xc0));
  checkPayload(nest(493));
  assert.throws(() => checkPayload(nest(494)), PayloadRefused);
  // And the client drops such a message.
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  const good = await packMessage({ source: a.identity, destinationHash: b.client.address, sourceHash: a.client.address, timestamp: 1, content: 'x' });
  const bad = bytes.concat(good.packed.subarray(0, 96), payload(map([[1, 'a'], [1, 'b']])));
  await a.endpoint.send(b.client.address, bad.subarray(16));
  await medium.advance(1);
  assert.equal(got.length, 0);
  assert.equal(await readMessage(good.packed).then((m) => m.text), 'x');
});

test('uploads: the stamp cost, one packet whenever it fits the link MDU, a Resource otherwise (Our rules §6.3, §8.3)', async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 8, flexibility: 3 });
  await introduce(a, b);
  await a.client.setPropagationNode(node.dest.hash);
  assert.equal(stampCostFor(a.client.node), 16, 'until the announce: 16');
  await node.announce();
  await medium.settle();
  assert.equal(stampCostFor(a.client.node), 5, 'its cost less its flexibility');
  assert.equal(stampCostFor({ stampCost: 2, flexibility: 3 }), 0);
  // 150 bytes of content make an upload of 398 bytes: over stock's 319, within the link MDU.
  const sizes = [150, 1500];
  const outgoings = [];
  for (const size of sizes) {
    outgoings.push(a.client.send(await a.client.compose({ to: b.client.address, content: text(size), notify: false }), { method: 'propagated' }));
  }
  await medium.advance(10);
  assert.deepEqual(outgoings.map((o) => o.state), ['sent', 'sent']);
  assert.deepEqual(node.uploads.map((u) => u.as), ['packet', 'resource']);
  assert.ok(node.uploads[0].length > 319 && node.uploads[0].length <= 431, `an upload of ${node.uploads[0].length} bytes`);
  // A stamp the node does not take: [0xf5], the link closed, the upload failed.
  node.stampCost = 40;
  const refused = a.client.send(await a.client.compose({ to: b.client.address, content: 'too cheap', notify: false }), { method: 'propagated' });
  await medium.advance(5);
  assert.equal(refused.state, 'failed');
  assert.equal(refused.error.code, 'refused');
});

test('/get: the list, one message at a time, held ones skipped, everything purged at the end (Our rules §7.5)', async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
  await introduce(a, b);
  for (const side of [a, b]) {
    await side.client.setPropagationNode(node.dest.hash);
    await side.endpoint.remember({ publicKey: node.identity.publicKey, name: 'lxmf.propagation' });
  }
  for (const words of ['first', 'second', 'third']) a.client.send(await a.client.compose({ to: b.client.address, content: words, notify: false }), { method: 'propagated' });
  await medium.advance(10);
  const tids = [...node.held.get(b.client.addressHex).keys()];
  assert.equal(tids.length, 3);
  // Bob already holds one of them (pushed over its link before).
  await b.client.held.add(tids[0]);
  const got = messagesOf(b.client);
  const result = await (async () => {
    const run = b.client.fetch();
    await medium.advance(10);
    return run;
  })();
  assert.deepEqual(result, { listed: 3, downloaded: 2, purged: 3 });
  assert.equal(got.length, 2);
  assert.ok(got.every((m) => m.method === 'propagated' && m.validity === 'validated'));
  const requests = node.requests.map((r) => msgpack.encode(r)).map(bytes.toHex);
  assert.equal(requests[0], '92c0c0', 'the list first');
  const downloads = node.requests.slice(1, -1);
  assert.equal(downloads.length, 2);
  for (const r of downloads) assert.ok(Array.isArray(r[0]) && r[0].length === 1 && r[1] === null, 'one message at a time, [[id], nil]');
  const purge = node.requests.at(-1);
  assert.equal(purge[0], null);
  assert.deepEqual(purge[1].map(bytes.toHex).sort(), [...tids].sort(), 'one purge of everything at the end');
  assert.equal(node.held.get(b.client.addressHex).size, 0);
});

test('auto: a propagated copy after 5 s without proof, 1 s for an unreachable contact, and at once on failure; a Distro only through the node (Our rules §6.3)', async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
  await introduce(a, b);
  await a.client.setPropagationNode(node.dest.hash);
  await a.endpoint.remember({ publicKey: node.identity.publicKey, name: 'lxmf.propagation' });
  // Bob never proves: his packets are lost.
  medium.drop = (side) => side.name === 'bob';
  for (const [unreachable, wait] of [[false, 5], [true, 1]]) {
    const before = node.uploads.length;
    const outgoing = a.client.send(await a.client.compose({ to: b.client.address, content: `wait ${wait}`, notify: false }), { unreachable });
    await medium.advance(wait - 0.1);
    assert.equal(node.uploads.length, before, `not before ${wait} s`);
    await medium.advance(2);
    assert.equal(node.uploads.length, before + 1, `after ${wait} s`);
    assert.equal(outgoing.state, 'sent');
  }
  medium.drop = null;
  // A Distro Address: only through the node, at once.
  await a.endpoint.remember({ publicKey: b.identity.publicKey, name: 'lxmf.delivery', appData: distroAppData(null) });
  const before = node.uploads.length;
  const distro = a.client.send(await a.client.compose({ to: b.client.address, content: 'for the distro', notify: false }));
  await medium.advance(1);
  assert.deepEqual(distro.methods, ['propagated']);
  assert.equal(node.uploads.length, before + 1);
  void Context;
});
