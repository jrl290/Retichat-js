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

import { Identity, msgpack, bytes } from '../lib/reticulum/index.js';
import { Context, decodePacket, encodePacket, PacketType } from '../lib/reticulum/packet.js';
import { Emitter } from '../lib/reticulum/emitter.js';
import { packMessage, readMessage } from '../lib/lxmf/message.js';
import { readDeliveryAppData, distroAppData } from '../lib/lxmf/announce_data.js';
import { Field } from '../lib/lxmf/fields.js';
import { checkPayload, PayloadRefused, NotMsgpack } from '../lib/lxmf/payload.js';
import { lxmfData, stampCostFor, transientIdOf } from '../lib/lxmf/propagation.js';
import { PUSH_PATH } from '../lib/lxmf/client.js';
import { Medium, addClient, addNode, hearDelivery, introduce } from './helpers.js';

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

test('it looks whether an announce is due each time the exchange registers, then every 300 s while up (Our rule §4.1)', async () => {
  const { medium, a } = await pair();
  const iface = a.endpoint.interface;
  iface.isUp = false;
  a.client.announceWith(iface);
  // A new name makes an announce due, so the next look shows.
  const rename = (name) => {
    a.client.displayName = name;
  };
  const announces = () => contexts(a).filter(([type]) => type === 1).length;
  iface.isUp = true;
  iface.emit('registered');
  iface.emit('up');
  await medium.settle();
  assert.equal(announces(), 1);
  rename('Alice');
  await medium.advance(299);
  assert.equal(announces(), 1);
  await medium.advance(2);
  assert.equal(announces(), 2);
  await medium.advance(600);
  assert.equal(announces(), 2, 'none when none is due');
  iface.isUp = false;
  iface.emit('down');
  rename('Alice B.');
  await medium.advance(900);
  assert.equal(announces(), 2, 'none while the exchange is down');
  iface.isUp = true;
  iface.emit('registered');
  await medium.settle();
  assert.equal(announces(), 3);
});

test('a message goes opportunistically up to 287 bytes, as a link packet up to 319, then as a Resource; each is proved (§6)', async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  const sizes = [287, 288, 319, 320, 5000];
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

test('the largest opportunistic packet is 483 bytes, and 499 once a transport node has put its own address in (§5.3)', async () => {
  const { medium, a, b } = await pair();
  a.client.send(await a.client.compose({ to: b.client.address, content: text(287), notify: false }));
  await medium.advance(1);
  const packets = a.sent.map((raw) => decodePacket(raw)).filter((p) => p.packetType === PacketType.DATA && bytes.toHex(p.destination) === b.client.addressHex);
  assert.equal(packets.length, 1);
  const onTheWay = encodePacket({ ...packets[0], headerType: 1, transportType: 1, transportId: new Uint8Array(16) });
  assert.deepEqual([packets[0].raw.length, onTheWay.length], [483, 499]);
});

test("LXMF 1.1's largest opportunistic message, 295 bytes of content, is taken and proved (§5.3)", async () => {
  const { medium, a, b } = await pair();
  const got = messagesOf(b.client);
  const message = await a.client.compose({ to: b.client.address, content: text(295), notify: false });
  assert.equal(message.withoutDestination.length, 391);
  const packet = await a.endpoint.send(b.client.address, message.withoutDestination);
  await medium.advance(1);
  assert.equal(packet.state, 'proved');
  assert.deepEqual(got.map((m) => [m.message.hashHex, m.method, m.validity]), [[message.hashHex, 'opportunistic', 'validated']]);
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
  // Its hash is a seen hash, so the same notification again is dropped (§9, L4).
  assert.ok(a.client.seen.has(notification.hashHex));
  b.client.send(notification, { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(notifications.length, 1, 'a repeated notification is dropped');
  // Any notification with the ticket counts, whoever its source and whatever its signature (§9, L3).
  const carol = await addClient(medium, 'carol');
  await hearDelivery(carol.endpoint, a.identity); // Alice never learns Carol's key
  const second = await a.client.compose({ to: b.client.address, content: 'notify me' });
  const secondSent = a.client.send(second, { method: 'opportunistic' });
  await medium.advance(1);
  const fromCarol = await carol.client.compose({ to: a.client.address, content: '', fields: new Map([[Field.TICKET, second.fields.get(Field.TICKET)]]), notify: false });
  carol.client.send(fromCarol, { method: 'opportunistic' });
  await medium.advance(1);
  assert.equal(notifications.length, 2);
  assert.equal(secondSent.deliveredBy, 'notification', 'from a source Alice cannot check');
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

test('reading (§5.4): a time above 2^63 - 1 reads as 0; bytes that are not msgpack are not a message, not refused whole; the look reads past a byte after the payload', async () => {
  const read = (payload) => readMessage(bytes.concat(new Uint8Array(96).fill(1), payload));
  const withTime = (time) => bytes.concat(Uint8Array.of(0x94), time, Uint8Array.of(0xc4, 0x00, 0xc4, 0x00, 0x80));
  assert.equal((await read(withTime(bytes.fromHex('cf7fffffffffffffff')))).timestamp, Number((1n << 63n) - 1n), '2^63 - 1 is that number');
  assert.equal((await read(withTime(bytes.fromHex('cf8000000000000000')))).timestamp, 0, '2^63 reads as 0');
  assert.equal((await read(withTime(bytes.fromHex('d3ffffffffffffffff')))).timestamp, -1, 'a negative integer is that number');
  assert.equal((await read(withTime(Uint8Array.of(0xc3)))).timestamp, 0, 'true is no number');
  const whole = withTime(bytes.fromHex('cb41daac4f14900000'));
  const cut = whole.subarray(0, whole.length - 1);
  assert.throws(() => checkPayload(cut), NotMsgpack, 'a value that ends early');
  assert.throws(() => checkPayload(Uint8Array.of(0xc1)), NotMsgpack, 'a byte that is no msgpack type');
  assert.equal(await read(cut), null);
  assert.equal(await read(Uint8Array.of(0xc1)), null);
  // The client takes a message with a byte after its payload, and the filter's look sees its fields.
  const looks = [];
  const { medium, a, b } = await pair({ bob: { filter: (x) => (looks.push(x.peekFields()), 'source') } });
  const got = messagesOf(b.client);
  const sent = await packMessage({ source: a.identity, destinationHash: b.client.address, sourceHash: a.client.address, timestamp: 1, content: 'trailing', fields: new Map([[Field.TICKET, 'abc']]) });
  await a.endpoint.send(b.client.address, bytes.concat(sent.packed.subarray(16), Uint8Array.of(0xc0)));
  await medium.advance(1);
  assert.equal(got.length, 1);
  assert.equal(got[0].message.text, 'trailing');
  assert.equal(looks[0].get(Field.TICKET), 'abc');
});

test('two keys are one when stock LXMF takes them as equal; an array key is never compared (Our rule §2)', () => {
  const h = bytes.fromHex;
  const payload = (fields) => bytes.concat(Uint8Array.of(0x94), msgpack.encode(msgpack.float64(1)), msgpack.encode(new Uint8Array(0)), msgpack.encode(new Uint8Array(0)), fields);
  const twoKeys = (k1, k2) => payload(bytes.concat(Uint8Array.of(0x82), k1, Uint8Array.of(0xc0), k2, Uint8Array.of(0xc0)));
  const float = (x, size) => {
    const b = new Uint8Array(1 + size);
    const view = new DataView(b.buffer);
    if (size === 4) (b[0] = 0xca), view.setFloat32(1, x);
    else (b[0] = 0xcb), view.setFloat64(1, x);
    return b;
  };
  const refused = (k1, k2, why) => assert.throws(() => checkPayload(twoKeys(k1, k2)), PayloadRefused, why);
  const taken = (k1, k2, why) => assert.doesNotThrow(() => checkPayload(twoKeys(k1, k2)), why);
  refused(h('01'), h('cc01'), '1 as a fixint and as cc 01');
  refused(h('01'), float(1, 4), '1 and 1.0 as float32');
  refused(float(1, 4), float(1, 8), '1.0 as float32 and as float64');
  refused(h('c3'), h('01'), 'true and 1');
  refused(h('00'), float(-0, 8), '0 and -0.0');
  refused(h('c2'), float(-0, 4), 'false and -0.0');
  taken(h('cfffffffffffffffff'), float(2 ** 64, 8), '2^64 - 1 is not the float 2^64');
  taken(float(NaN, 8), float(NaN, 8), 'NaN equals no key, not even NaN');
  refused(h('a3616263'), h('d903616263'), 'str of the same code points, either header');
  taken(h('a2c3a9'), h('a365cc81'), 'str is never normalised: e-acute, composed and decomposed');
  taken(h('a161'), h('c40161'), 'a str never equals a bin');
  refused(h('c40161'), h('c5000161'), 'bin of the same bytes, either header');
  refused(h('c0'), h('c0'), 'nil and nil');
  refused(h('d60501020304'), h('c7040501020304'), 'ext of one type and data, whatever its encoding');
  taken(h('d60501020304'), h('d60601020304'), 'ext of another type');
  // A timestamp (ext -1) by the instant it names, to the microsecond.
  const u = (n, size) => {
    const b = new Uint8Array(size);
    const view = new DataView(b.buffer);
    if (size === 4) view.setUint32(0, Number(n));
    else view.setBigUint64(0, BigInt(n));
    return b;
  };
  const t32 = (sec) => bytes.concat(h('d6ff'), u(sec, 4));
  const t64 = (sec, ns) => bytes.concat(h('d7ff'), u((BigInt(ns) << 34n) | BigInt(sec), 8));
  const t96 = (sec, ns) => bytes.concat(h('c70cff'), u(ns, 4), u(sec, 8));
  refused(t32(1000), t64(1000, 0), 'one instant in 32 and 64 bits');
  refused(t32(1000), t96(1000, 0), 'one instant in 32 and 96 bits');
  refused(t64(1000, 1000), t64(1000, 1999), 'within one microsecond');
  taken(t64(1000, 1000), t64(1000, 2000), 'a microsecond apart');
  taken(t32(1000), h('d60501020304'.replace('05', 'ff').replace('01020304', '000003e9')), 'another second');
  // An array key is never compared; one that holds a map anywhere refuses.
  taken(h('9101'), h('9101'), 'a repeated array key holding no map');
  assert.throws(() => checkPayload(payload(h('81919191' + '80' + 'c0'))), PayloadRefused, 'an array key holding a map three levels in');
  // Depth: the payload at 0, the fields map at 1, a field's value at 2; every value counts.
  const fieldNesting = (arrays, innermost) => payload(bytes.concat(h('8101'), new Uint8Array(arrays).fill(0x91), innermost));
  assert.equal(checkPayload(fieldNesting(491, h('00'))).deepest, 493);
  assert.throws(() => checkPayload(fieldNesting(492, h('00'))), PayloadRefused, 'a scalar at 494');
  assert.equal(checkPayload(fieldNesting(491, h('90'))).deepest, 493, 'an empty array counts as a value too');
});

test('a message on a delivery link for another address is dropped before anything else, unproved (Our rule §7.2)', async () => {
  const asked = [];
  const { medium, a, b } = await pair({ bob: { filter: (x) => (asked.push(x.sourceHex), 'source') } });
  const got = messagesOf(b.client);
  const elsewhere = bytes.fromHex('00112233445566778899aabbccddeeff');
  const small = await packMessage({ source: a.identity, destinationHash: elsewhere, sourceHash: a.client.address, timestamp: 1, content: 'not for bob' });
  const large = await packMessage({ source: a.identity, destinationHash: elsewhere, sourceHash: a.client.address, timestamp: 2, content: text(2000) });
  const link = a.endpoint.openLink(b.client.address);
  await medium.advance(1);
  const packet = await link.send(small.packed, { expectProof: true });
  const resource = link.sendResource(large.packed);
  await medium.advance(5);
  assert.equal(packet.state, 'sent', 'the link packet is never proved');
  await resource.done; // Reticulum proves a Resource on assembly (§7.2)
  assert.equal(got.length, 0);
  assert.deepEqual(asked, [], 'not even the filter is asked');
  // The same link still carries a message for Bob.
  const forBob = await packMessage({ source: a.identity, destinationHash: b.client.address, sourceHash: a.client.address, timestamp: 3, content: 'for bob' });
  const proved = await link.send(forBob.packed, { expectProof: true });
  await medium.advance(1);
  assert.equal(proved.state, 'proved');
  assert.deepEqual(got.map((m) => m.message.text), ['for bob']);
});

test('uploads: the stamp cost, one packet whenever it fits the link MDU, a Resource otherwise (Our rules §6.3, §8.3)', async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 8, flexibility: 3 });
  await introduce(a, b);
  await a.client.setPropagationNode(node.dest.hash);
  assert.equal(stampCostFor(a.client.node), 20, 'until the announce: 20');
  await node.announce();
  await medium.settle();
  assert.equal(stampCostFor(a.client.node), 20, 'a node that takes 5 hands it on to nodes that take 19.5');
  assert.equal(stampCostFor({ stampCost: 22.5, flexibility: 3 }), 20);
  assert.equal(stampCostFor({ stampCost: 25.5, flexibility: 3 }), 23, 'a node that takes 22.5 is given that, rounded up');
  assert.equal(stampCostFor(a.client.node, a.client.uploadCost), 5, 'these tests stamp at what their node takes');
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

test('auto: while a direct Resource moves, only time without progress counts toward the propagated copy (Our rule §6.3)', async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
  await introduce(a, b);
  await a.client.setPropagationNode(node.dest.hash);
  await a.endpoint.remember({ publicKey: node.identity.publicKey, name: 'lxmf.propagation' });
  // The direct link is a stand-in whose Resource moves only when the test
  // says. (The medium has no slow mode for clients: their work waits on the
  // network, so a medium with latency would never settle.)
  const resources = [];
  a.client._linkTo = async () => ({
    sendResource() {
      const resource = new Emitter();
      resource.done = new Promise(() => {});
      resources.push(resource);
      return resource;
    },
  });
  const outgoing = a.client.send(await a.client.compose({ to: b.client.address, content: text(2000), notify: false }));
  const steps = [];
  outgoing.on('progress', (p) => steps.push(p.sent));
  await medium.settle();
  assert.equal(resources.length, 1, 'it goes directly as a Resource');
  assert.equal(outgoing.resource, resources[0]);
  // It moves for 20 s, a step every 4 s: no copy, though no proof came within 5 s.
  for (let t = 4; t <= 20; t += 4) {
    await medium.advance(4);
    resources[0].emit('progress', { sent: t, total: 100 });
  }
  assert.deepEqual(steps, [4, 8, 12, 16, 20], 'each step is the message\'s progress too');
  await medium.advance(4.9);
  assert.deepEqual(outgoing.methods, ['direct'], 'no copy while it moved');
  // Then it stops: the copy goes 5 s after its last step.
  await medium.advance(0.2);
  assert.deepEqual(outgoing.methods, ['direct', 'propagated']);
  assert.ok(a.log.lines.some((l) => l.message.includes('showed no progress for 5 s')));
  await medium.advance(5);
  assert.equal(outgoing.state, 'sent');
  // A Resource that never moves after it starts: the copy goes 5 s after the start.
  const still = a.client.send(await a.client.compose({ to: b.client.address, content: text(2001), notify: false }));
  await medium.advance(4.9);
  assert.deepEqual(still.methods, ['direct']);
  await medium.advance(0.2);
  assert.deepEqual(still.methods, ['direct', 'propagated']);
});

test('a push from the RFed node is answered: [true] when held, [false, "failed"] when unreadable or not ours, [false, "invalid"] (Our rules §7.5)', async () => {
  const medium = new Medium();
  let stranger = null;
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob', { filter: ({ sourceHex }) => (sourceHex === stranger ? false : 'source') });
  const c = await addClient(medium, 'carol');
  stranger = c.client.addressHex;
  await introduce(a, b, c);
  const got = messagesOf(b.client);
  // Bob's RFed link: Bob opens it, and the RFed node pushes on it.
  const rfed = medium.add('rfed');
  const rfedDest = await rfed.endpoint.addDestination(await Identity.create(), 'rfed.node', { acceptLinks: true });
  let rfedLink = null;
  rfedDest.on('link', (link) => (rfedLink = link));
  await b.endpoint.remember({ publicKey: rfedDest.identity.publicKey, name: 'rfed.node' });
  const link = b.endpoint.openLink(rfedDest.hash);
  await medium.advance(1);
  const distroHash = bytes.fromHex('d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0');
  const distroPushes = [];
  await b.client.servePushes(link, { distro: { hash: distroHash, handle: async (data) => (distroPushes.push(data), [true]) } });
  const push = async (data) => {
    const request = rfedLink.request(PUSH_PATH, data);
    await medium.advance(1);
    return (await request.response).data;
  };
  const dataFrom = async (from, content) => lxmfData(await from.client.compose({ to: b.client.address, content, notify: false }), b.identity, { random: from.endpoint.random });
  // A message for Bob: taken as fetched, its transient id held.
  const first = await dataFrom(a, 'pushed');
  assert.deepEqual(await push(first), [true]);
  assert.deepEqual(got.map((m) => [m.message.text, m.method]), [['pushed', 'propagated']]);
  assert.ok(b.client.held.has(bytes.toHex(await transientIdOf(first))), 'noted as held, so /get purges it unread');
  assert.deepEqual(await push(first), [true], 'held already');
  assert.equal(got.length, 1);
  // Dropped by the filter: held all the same.
  const fromStranger = await dataFrom(c, 'from a stranger');
  assert.deepEqual(await push(fromStranger), [true]);
  assert.equal(got.length, 1);
  assert.ok(b.client.held.has(bytes.toHex(await transientIdOf(fromStranger))));
  // Refused whole (§2): held, and answered [true] (L10).
  const repeatsAKey = bytes.concat(b.client.address, await b.identity.encrypt(bytes.concat(
    a.client.address, new Uint8Array(64), bytes.fromHex('94cb41daac4f00900000c400c40082a16b01a16b02'))));
  assert.deepEqual(await push(repeatsAKey), [true]);
  assert.ok(b.client.held.has(bytes.toHex(await transientIdOf(repeatsAKey))), 'a message refused whole is held');
  assert.equal(got.length, 1);
  // One Bob cannot read waits at the node for the next /get: not held.
  const garbled = bytes.concat(b.client.address, new Uint8Array(120).fill(7));
  assert.deepEqual(await push(garbled), [false, 'failed']);
  assert.equal(b.client.held.has(bytes.toHex(await transientIdOf(garbled))), false);
  const notAMessage = bytes.concat(b.client.address, await b.identity.encrypt(bytes.concat(a.client.address, new Uint8Array(64), msgpack.encode('no message'))));
  assert.deepEqual(await push(notAMessage), [false, 'failed']);
  assert.equal(b.client.held.has(bytes.toHex(await transientIdOf(notAMessage))), false);
  // For neither Bob's address nor his Distro's.
  assert.deepEqual(await push(bytes.concat(a.client.address, new Uint8Array(100))), [false, 'failed']);
  // Bob's Distro: to its own handling, whose answer goes back.
  const forDistro = bytes.concat(distroHash, new Uint8Array(100).fill(1));
  assert.deepEqual(await push(forDistro), [true]);
  assert.deepEqual(distroPushes.map(bytes.toHex), [bytes.toHex(forDistro)]);
  // A Distro handler that gives no answer: the RFed node still hears back.
  assert.deepEqual(await b.client.answerPush(forDistro, { distro: { hash: distroHash, handle: async () => undefined } }), [false, 'failed']);
  assert.deepEqual(await b.client.answerPush(forDistro, { distro: { hash: distroHash, handle: async () => { throw new Error('no'); } } }), [false, 'failed']);
  // Not a bin of more than 16 bytes.
  assert.deepEqual(await push('a str'), [false, 'invalid']);
  assert.deepEqual(await push(new Uint8Array(16)), [false, 'invalid']);
  assert.deepEqual(await push(null), [false, 'invalid']);
});

test('a str key starting with U+FEFF is a key of its own (§2: str keys compared by their code points)', () => {
  // [0.0, b"", b"", {"\ufeffa": 1, "a": 2}]: two keys, not a repeat.
  assert.doesNotThrow(() => checkPayload(bytes.fromHex('94cb0000000000000000c400c40082a4efbbbf6101a16102')));
  assert.throws(() => checkPayload(bytes.fromHex('94cb0000000000000000c400c40082a4efbbbf6101a4efbbbf6102')), PayloadRefused);
});

test('a delivery announce: the name as the web client reads it, and as stock does (Our rule §4.1)', async () => {
  const address = bytes.fromHex('0123456789abcdef0123456789abcdef');
  const read = (appData) => readDeliveryAppData(appData, { address });
  const array = (first) => bytes.concat(Uint8Array.of(0x93), first, Uint8Array.of(0xc0, 0x90));
  const bin = (text) => bytes.concat(Uint8Array.of(0xc4, bytes.utf8(text).length), bytes.utf8(text));
  const str = (text) => bytes.concat(Uint8Array.of(0xa0 | bytes.utf8(text).length), bytes.utf8(text));
  assert.deepEqual([read(array(bin('Alice'))).displayName, read(array(bin('Alice'))).stockDisplayName], ['Alice', 'Alice']);
  assert.deepEqual([read(array(str('Bob'))).displayName, read(array(str('Bob'))).stockDisplayName], ['Bob', null], 'a str: the web client reads it, stock does not');
  assert.equal(read(array(bin('  Carol\0 '))).displayName, 'Carol', 'NUL removed, the ends trimmed');
  for (const anonymous of ['Anonymous Peer', 'anonymous peer', 'ANONYMOUS PEER', ' Anonymous Peer ']) {
    assert.equal(read(array(bin(anonymous))).displayName, null, anonymous);
    assert.equal(read(array(bin(anonymous))).stockDisplayName, anonymous.trim());
  }
  assert.equal(read(array(bin('Dave (0123456789ab)'))).displayName, 'Dave', 'the old ending, its own address');
  assert.equal(read(array(bin('Dave (0123456789AB)'))).displayName, 'Dave');
  assert.equal(read(array(bin('Dave (ffffffffffff)'))).displayName, 'Dave (ffffffffffff)', 'another address: a name like any other');
  assert.equal(readDeliveryAppData(bytes.concat(Uint8Array.of(0x93), bin('Dave (0123456789ab)'), Uint8Array.of(0xc0, 0x90))).displayName, 'Dave (0123456789ab)', 'no address given: left as it is');
  assert.equal(read(array(bin('Anonymous Peer (0123456789ab)'))).displayName, 'Anonymous Peer', 'the placeholder is looked for before the old ending comes off (§4.1)');
  assert.equal(read(array(Uint8Array.of(0xc4, 0x02, 0xc3, 0x28))).displayName, null, 'bytes that are not UTF-8 give no name');
  assert.equal(read(bytes.utf8('Old Client')).displayName, 'Old Client', 'app data that is not an array is the name');
  assert.equal(read(bytes.utf8('Old Client')).stockDisplayName, 'Old Client');
  // And the client tells the application, with the address.
  const { medium, a, b } = await pair();
  const peers = [];
  b.client.on('peer', (p) => peers.push(p));
  a.client.displayName = 'Alice';
  await a.client.announce();
  await medium.settle();
  assert.deepEqual(peers.map((p) => [p.hashHex, p.displayName, p.stockDisplayName, p.distro]), [[a.client.addressHex, 'Alice', 'Alice', false]]);
});

test("a received message's fields are keyed as the phones key them: any integer width, and no float keys (the old client's rule, L13)", async () => {
  const h = bytes.fromHex;
  const payload = bytes.concat(h('94'), msgpack.encode(msgpack.float64(1)), h('c400'), h('c40178'),
    h('83'), h('cb4014000000000000'), h('91' + '92a161c40101'), // 5.0 as a float: no field
    h('cf000000000000000c'), h('b0' + '30313233343536373839616263646566'), // 12 as a uint 64: the ticket field
    h('cd0006'), h('92a477656270c40102')); // 6 as a uint 16: the image field
  const packed = bytes.concat(new Uint8Array(16).fill(1), new Uint8Array(16).fill(2), new Uint8Array(64), payload);
  const message = await readMessage(packed);
  assert.deepEqual([...message.fields.keys()], [12, 6]);
  assert.equal(message.fields.get(12), '0123456789abcdef');
  assert.equal(message.fields.has(5), false);
});

test("a send says when it is handed to the network, each way it goes, and not before: 'going' (LXMF_BEHAVIOUR.md §11.1)", async () => {
  const medium = new Medium();
  const a = await addClient(medium, 'alice');
  const b = await addClient(medium, 'bob');
  const node = await addNode(medium, { stampCost: 1, flexibility: 0 });
  await introduce(a, b);
  await a.client.setPropagationNode(node.dest.hash);
  await node.announce();
  await medium.settle();
  const said = (outgoing) => {
    const ways = [];
    outgoing.on('going', (way) => ways.push({ way, sentBefore: a.sent.length }));
    return ways;
  };
  // One packet: said just before the packet is handed on.
  const small = a.client.send(await a.client.compose({ to: b.client.address, content: 'small', notify: false }));
  const smallWays = said(small);
  const before = a.sent.length;
  await medium.advance(2);
  assert.deepEqual(smallWays.map((w) => w.way), ['opportunistic']);
  assert.equal(smallWays[0].sentBefore, before, 'nothing of it had gone before');
  assert.deepEqual(small.went, ['opportunistic']);
  assert.equal(small.state, 'delivered');
  // Over a link: said once the link is up, before the message goes on it.
  const big = a.client.send(await a.client.compose({ to: b.client.address, content: text(400), notify: false }));
  const bigWays = said(big);
  await medium.advance(3);
  assert.deepEqual(bigWays.map((w) => w.way), ['direct']);
  assert.deepEqual(big.went, ['direct']);
  assert.equal(big.state, 'delivered');
  // An upload to the propagation node: said before the upload goes.
  const upload = a.client.send(await a.client.compose({ to: b.client.address, content: 'through the node', notify: false }), { method: 'propagated' });
  const uploadWays = said(upload);
  await medium.advance(10);
  assert.deepEqual(uploadWays.map((w) => w.way), ['propagated']);
  assert.equal(upload.state, 'sent');
  // A send that never goes (its stamp cancelled while it waits) never says it.
  const never = a.client.send(await a.client.compose({ to: b.client.address, content: 'never', notify: false }), { method: 'propagated', stamp: null });
  const neverWays = said(never);
  never.cancel('the user cancelled it');
  await medium.advance(5);
  assert.deepEqual(neverWays, []);
  assert.deepEqual(never.went, []);
  assert.equal(never.state, 'failed');
});
