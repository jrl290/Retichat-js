// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Every vector of vectors/lxmf_vectors.json, byte for byte (LXMF_BEHAVIOUR.md §11).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { Identity, Endpoint, VirtualClock, msgpack, bytes } from '../lib/reticulum/index.js';
import { sha256, X25519Pair } from '../lib/reticulum/crypto.js';
import { destinationHashFor } from '../lib/reticulum/names.js';
import { decodePacket } from '../lib/reticulum/packet.js';
import { pathHashOf } from '../lib/reticulum/requests.js';
import { MAX_OPPORTUNISTIC_CONTENT, packMessage, readMessage, validityOf, Validity, withStamp } from '../lib/lxmf/message.js';
import { deliveryAppData, distroAppData, readDeliveryAppData, readPropagationAppData } from '../lib/lxmf/announce_data.js';
import { checkPayload, PayloadRefused } from '../lib/lxmf/payload.js';
import { Field, isDeliveryNotification, lxmfTicketOf, messageDisplayNameOf } from '../lib/lxmf/fields.js';
import { MESSAGE_STAMP_ROUNDS, PROPAGATION_STAMP_ROUNDS, stampValue, ticketStamp, workblock, digestMeetsCost } from '../lib/lxmf/stamps.js';
import { GET_PATH, getOneRequest, isUploadRefusal, listRequest, lxmfData, openLxmfData, packUpload, purgeRequest, readGetAnswer, transientIdOf, NodeError } from '../lib/lxmf/propagation.js';

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, '..', 'vectors', 'lxmf_vectors.json'), 'utf8')).vectors;
const hex = bytes.toHex;
const unhex = bytes.fromHex;

const ids = {};
async function id(name) {
  if (!ids[name]) ids[name] = await Identity.fromPrivateKey(unhex(V[`identity_${name}`].private_key));
  return ids[name];
}
const deliveryOf = async (name) => destinationHashFor('lxmf.delivery', await id(name));

/** Packs a vector's message again from its parts; `fields` and `stamp` as the vector's payload has them. */
async function repack(v, { fields, stamp = null } = {}) {
  const payload = msgpack.decode(unhex(v.packed).subarray(96), { wrapFloats: true });
  return packMessage({
    source: await id(v.from.replace('identity_', '')),
    destinationHash: await deliveryOf(v.to.replace('identity_', '')),
    sourceHash: await deliveryOf(v.from.replace('identity_', '')),
    timestamp: v.timestamp,
    title: unhex(v.title === '' ? '' : v.title),
    content: unhex(v.content),
    fields: fields ?? payload[3],
    stamp,
  });
}

/** Checks a message vector both ways: made again byte for byte, and read back. */
async function checkMessage(v, options) {
  const made = await repack(v, options);
  assert.equal(hex(made.packed), v.packed);
  assert.equal(hex(made.hash), v.hash);
  assert.equal(hex(made.signature), v.signature);
  const read = await readMessage(unhex(v.packed));
  assert.equal(hex(read.hash), v.hash);
  assert.equal(read.timestamp, v.timestamp);
  assert.equal(hex(read.content), v.content);
  assert.equal(await validityOf(read, await id(v.from.replace('identity_', ''))), Validity.VALIDATED);
  assert.equal(await validityOf(read, await id('node')), Validity.INVALID);
  assert.equal(await validityOf(read, null), Validity.SOURCE_UNKNOWN);
  return { made, read };
}

test('identity_alice, identity_bob, identity_node (§3)', async () => {
  for (const name of ['alice', 'bob', 'node']) {
    const v = V[`identity_${name}`];
    const own = await id(name);
    assert.equal(hex(own.publicKey), v.public_key);
    assert.equal(own.hashHex, v.identity_hash);
  }
});

test('addresses (§3)', async () => {
  const v = V.addresses;
  assert.equal(hex(await deliveryOf('alice')), v.alice_lxmf_delivery);
  assert.equal(hex(await deliveryOf('bob')), v.bob_lxmf_delivery);
  assert.equal(hex(await destinationHashFor('lxmf.propagation', await id('node'))), v.node_lxmf_propagation);
});

test('delivery_announce_data (§4.1)', async () => {
  assert.equal(V.delivery_announce_data.examples.length, 5);
  for (const ex of V.delivery_announce_data.examples) {
    const read = readDeliveryAppData(unhex(ex.app_data));
    assert.equal(read.stockDisplayName, ex.stock_reads.display_name, ex.what);
    assert.equal(read.stampCost, ex.stock_reads.stamp_cost, ex.what);
    assert.equal(read.compression, ex.stock_reads.compression, ex.what);
    // The web client's reading (Our rule): where the vector gives none of its own, the same name as stock's.
    assert.equal(read.displayName, ex.web_client_reads ? ex.web_client_reads.display_name : ex.stock_reads.display_name, ex.what);
  }
  const [noName, withName, , distro] = V.delivery_announce_data.examples;
  assert.equal(hex(deliveryAppData(null)), noName.app_data);
  assert.equal(hex(deliveryAppData('')), noName.app_data);
  assert.equal(hex(deliveryAppData('Alice')), withName.app_data);
  assert.equal(hex(distroAppData(null)), distro.app_data);
  assert.equal(readDeliveryAppData(unhex(distro.app_data)).distro, true);
  assert.equal(readDeliveryAppData(unhex(noName.app_data)).distro, false);
});

test('name_cleaning (§4.1)', () => {
  const v = V.name_cleaning;
  assert.equal(v.cases.length, 27);
  for (const c of v.cases) {
    const read = readDeliveryAppData(unhex(c.app_data), { address: unhex(v.address) });
    assert.equal(read.stockDisplayName, c.stock_reads, `${c.what}: stock's reading`);
    assert.equal(read.displayName, c.web_client_reads, `${c.what}: the web client's reading`);
  }
});

test('stock_name_trimming (§4.1)', () => {
  const v = V.stock_name_trimming;
  assert.deepEqual(v.removed_everywhere, ['0000']);
  assert.equal(v.trimmed_off_the_ends.length, 29);
  const array = (name) => bytes.concat(Uint8Array.of(0x93, 0xc4, bytes.utf8(name).length), bytes.utf8(name), Uint8Array.of(0xc0, 0x90));
  // Every character the vector names is trimmed off both ends, and none of them comes out inside.
  for (const cp of v.trimmed_off_the_ends.map((h) => parseInt(h, 16))) {
    const c = String.fromCodePoint(cp);
    assert.equal(readDeliveryAppData(array(`${c}a${c}b${c}`)).stockDisplayName, `a${c}b`, `U+${cp.toString(16)}`);
  }
  assert.equal(readDeliveryAppData(array('\0a\0b\0')).stockDisplayName, 'ab', 'U+0000 is removed wherever it is');
  for (const cp of [0x01, 0x07, 0x7f, 0x200b, 0xfeff, 0x2060]) {
    const c = String.fromCodePoint(cp);
    assert.equal(readDeliveryAppData(array(`${c}a${c}`)).stockDisplayName, `${c}a${c}`, `U+${cp.toString(16)} stays at the ends`);
  }
  assert.equal(v.cases.length, 9);
  for (const c of v.cases) assert.equal(readDeliveryAppData(unhex(c.app_data)).stockDisplayName, c.stock_reads, c.what);
});

test('payload_element_types (§5.4)', async () => {
  const v = V.payload_element_types;
  assert.equal(v.cases.length, 15);
  for (const c of v.cases) {
    const read = await readMessage(unhex(c.packed));
    if (c.web_client === 'not a message') {
      assert.equal(read, null, c.what);
      assert.equal(c.stock.hands_on && c.what !== 'a map of four with the keys 0 to 3', false, `${c.what}: stock refuses it too, but for the map (our rule)`);
      continue;
    }
    assert.ok(read, c.what);
    assert.equal(c.stock.hands_on, true, `${c.what}: stock hands it on`);
    assert.equal(hex(read.hash), c.hash, `${c.what}: the hash, over the bytes as received`);
    assert.equal(read.timestamp, c.web_client.time, `${c.what}: the time`);
    assert.equal(new TextDecoder().decode(read.title), c.web_client.title, `${c.what}: the title`);
    assert.equal(new TextDecoder().decode(read.content), c.web_client.content, `${c.what}: the content`);
    assert.equal(read.fields.size, c.web_client.fields, `${c.what}: the fields`);
  }
});

test('delivery_notification_cases (§9)', async () => {
  const v = V.delivery_notification_cases;
  assert.equal(v.cases.length, 5);
  for (const c of v.cases) {
    const read = await readMessage(unhex(c.packed));
    assert.ok(read, c.what);
    assert.equal(hex(read.hash), c.hash, c.what);
    const as = isDeliveryNotification(read) ? 'notification' : read.fields.get(Field.REACTION) instanceof Map ? 'reaction' : 'message';
    assert.equal(as, c.web_client_reads_as, c.what);
  }
});

test('field_keys (§9, Our rule: field numbers)', async () => {
  const v = V.field_keys;
  assert.equal(v.cases.length, 10);
  for (const c of v.cases) {
    const read = await readMessage(unhex(c.packed));
    assert.ok(read, c.what);
    assert.equal(hex(read.hash), c.hash, c.what);
    const numbers = [...read.fields.keys()].map(Number).sort((a, b) => a - b);
    assert.deepEqual(numbers, c.web_client_fields, `${c.what}: the fields the web client reads`);
    assert.equal(lxmfTicketOf(read.fields) !== null, c.web_client_fields.includes(12), `${c.what}: a ticket only under an integer key`);
  }
  const differs = v.cases.filter((c) => JSON.stringify(c.stock.finds) !== JSON.stringify(c.web_client_fields)).map((c) => c.what);
  assert.deepEqual(differs, ['the ticket under the float 64 12.0', 'the ticket under the float 32 12.0', 'an image under the float 64 6.0', 'a value under true'], 'where stock differs: a float key of an integral value, and true');
});

test('the keys inside d1 and inside a reaction are field numbers too (§9, Our rule)', async () => {
  const read = (fieldsHex) => readMessage(unhex('01'.repeat(96) + '94cb41daac4f14900000c400c400' + fieldsHex));
  const name = '4e616d65'; // "Name"
  assert.equal(messageDisplayNameOf((await read(`81ccd18100c404${name}`)).fields), 'Name', 'd1 key 0');
  assert.equal(messageDisplayNameOf((await read(`81ccd181cc00c404${name}`)).fields), 'Name', 'd1 key cc 00');
  assert.equal(messageDisplayNameOf((await read(`81ccd181cb0000000000000000c404${name}`)).fields), null, 'd1 key 0.0 is no key');
  assert.equal(messageDisplayNameOf((await read(`81ccd181c2c404${name}`)).fields), null, 'd1 key false is no key');
  const to = '07'.repeat(32);
  const reaction = (await read(`81408200c420${to}01c404f09f918d`)).fields.get(Field.REACTION);
  assert.ok(reaction instanceof Map && reaction.get(0) instanceof Uint8Array && reaction.get(1) instanceof Uint8Array, 'a reaction keyed 0 and 1');
  const floatKeyed = (await read(`814082cb0000000000000000c420${to}01c404f09f918d`)).fields.get(Field.REACTION);
  assert.ok(floatKeyed instanceof Map && floatKeyed.get(0) === undefined && floatKeyed.get(1) instanceof Uint8Array, 'a reaction keyed 0.0 has no REACTION_TO');
});

test('invalid_utf8_keys (§2)', () => {
  const v = V.invalid_utf8_keys;
  assert.equal(v.cases.length, 5);
  for (const c of v.cases) {
    const payload = unhex(c.payload);
    if (c.refused) assert.throws(() => checkPayload(payload), PayloadRefused, c.what);
    else assert.doesNotThrow(() => checkPayload(payload), c.what);
  }
});

test('sender_compression (§4.1)', () => {
  for (const c of V.sender_compression.cases) {
    const read = readDeliveryAppData(c.app_data === null ? null : unhex(c.app_data));
    assert.equal(read.compression, c.stock_sender_compresses, c.what);
  }
});

test('propagation_announce_data (§4.2)', () => {
  const v = V.propagation_announce_data;
  const read = readPropagationAppData(unhex(v.app_data));
  assert.equal(read !== null, v.stock_reads.valid);
  assert.equal(read.stampCost, v.stock_reads.stamp_cost);
  assert.equal(read.name, v.stock_reads.name);
  assert.equal(read.flexibility, 3);
  assert.equal(read.enabled, true);
  // Not valid as stock LXMF takes it: too short, element 2 not a bool, element 6 not a map.
  const value = msgpack.decode(unhex(v.app_data));
  assert.equal(readPropagationAppData(msgpack.encode(value.slice(0, 6))), null);
  assert.equal(readPropagationAppData(msgpack.encode([value[0], value[1], 1, ...value.slice(3)])), null);
  assert.equal(readPropagationAppData(msgpack.encode([...value.slice(0, 6), []])), null);
});

/** Bob's endpoint knowing Alice and Bob; Alice's knowing Bob (no ratchet). */
async function opportunisticPacket(v) {
  const random = [new Uint8Array(16), unhex(v.packet_ephemeral_private_key)]; // the endpoint draws its transport id first (R§6.4)
  const packet = unhex(v.packet);
  random.push(packet.subarray(19 + 32, 19 + 48));
  const endpoint = new Endpoint({ clock: new VirtualClock(v.timestamp), random: (n) => { const next = random.shift(); assert.equal(next.length, n); return next; }, log: () => {} });
  const sent = [];
  endpoint.attach({ connect() {}, send: (raw) => sent.push(raw) });
  const bob = await id('bob');
  await endpoint.remember({ publicKey: bob.publicKey, name: 'lxmf.delivery' });
  const { made } = await checkMessage(v);
  await endpoint.send(await deliveryOf('bob'), made.withoutDestination);
  return { made, raw: sent[0] };
}

test('payload_nesting (§2)', async () => {
  const v = V.payload_nesting;
  assert.equal(v.limit, 493);
  assert.equal(v.cases.length, 9);
  for (const c of v.cases) {
    const packed = unhex(c.packed);
    // The depth of its deepest value, counted with no limit...
    assert.equal(checkPayload(packed.subarray(96), { maxNesting: Infinity }).deepest, c.deepest, c.what);
    // ...and whether the web client refuses the message whole.
    if (c.refused) {
      await assert.rejects(readMessage(packed), PayloadRefused, c.what);
    } else {
      const read = await readMessage(packed);
      assert.ok(read, c.what);
      assert.equal(await validityOf(read, await id(c.from ? c.from.replace('identity_', '') : 'alice')), Validity.VALIDATED, c.what);
    }
  }
});

test('message_opportunistic (§5, §6.1)', async () => {
  const v = V.message_opportunistic;
  const { made, raw } = await opportunisticPacket(v);
  assert.equal(made.representation, 'opportunistic');
  assert.equal(hex(raw), v.packet);
  // Bob's side: the packet's plaintext, after his own hash, is the packed message.
  const bob = await id('bob');
  const opened = await bob.decrypt(decodePacket(raw).data);
  assert.equal(hex(bytes.concat(await deliveryOf('bob'), opened.plaintext)), v.packed);
});

test('message_opportunistic_largest (§5.3, §6.1)', async () => {
  const v = V.message_opportunistic_largest;
  const { made, raw } = await opportunisticPacket(v);
  assert.equal(made.contentSize, 295);
  assert.equal(made.representation, 'opportunistic');
  assert.equal(made.withoutDestination.length, 391);
  assert.equal(raw.length, 499);
  assert.equal(hex(raw), v.packet);
  // One byte more of content goes directly.
  const more = await packMessage({ source: await id('alice'), destinationHash: await deliveryOf('bob'), sourceHash: await deliveryOf('alice'), timestamp: v.timestamp, content: new Uint8Array(296).fill(0x7a) });
  assert.equal(more.representation, 'packet');
  assert.equal(v.one_byte_more_goes, 'direct');
});

test('message_direct_packet and message_direct_resource (§5.3, §6.2)', async () => {
  const p = (await checkMessage(V.message_direct_packet)).made;
  assert.equal(p.contentSize, 300);
  assert.equal(p.representation, 'packet');
  assert.ok(p.packed.length <= 431);
  const r = (await checkMessage(V.message_direct_resource)).made;
  assert.equal(r.contentSize, 320);
  assert.equal(r.packed.length, 432);
  assert.equal(r.representation, 'resource');
});

test('message_with_fields (§5.1, §9)', async () => {
  const v = V.message_with_fields;
  const fields = new Map([
    [0x05, [['notes.txt', bytes.utf8('attachment bytes')]]],
    [0x06, ['webp', unhex('180ac7f0b0bed18811596b53376c56564c22e199a1a0c062')]],
    [0xd1, new Map([[0, bytes.utf8('Alice')]])],
    [0x0c, '0123456789abcdef'],
  ]);
  const { read } = await checkMessage(v, { fields });
  assert.equal(hex(read.title), v.title);
  assert.deepEqual([...read.fields.keys()], [0x05, 0x06, 0xd1, 0x0c]);
  assert.equal(read.fields.get(0x0c), '0123456789abcdef');
});

test('message_reaction (§9)', async () => {
  const v = V.message_reaction;
  const fields = new Map([[0x40, new Map([[0, unhex(v.reacts_to)], [1, bytes.utf8('👍')]])]]);
  await checkMessage(v, { fields });
});

test('message_with_ticket (§8.2)', async () => {
  const v = V.message_with_ticket;
  const fields = new Map([[0x0c, [v.ticket_expires, unhex(v.ticket)]]]);
  const { read } = await checkMessage(v, { fields });
  const [expires, ticket] = read.fields.get(0x0c);
  assert.equal(expires, v.ticket_expires);
  assert.equal(hex(ticket), v.ticket);
});

test('message_stamped (§5.2, §8.1)', async () => {
  const v = V.message_stamped;
  const { read } = await checkMessage(v, { stamp: unhex(v.stamp) });
  assert.equal(hex(read.stamp), v.stamp);
  assert.equal(v.workblock_rounds, MESSAGE_STAMP_ROUNDS);
  const block = await workblock(unhex(v.hash), MESSAGE_STAMP_ROUNDS);
  assert.equal(hex(await sha256(block)), v.workblock_sha256);
  assert.equal(await stampValue(block, unhex(v.stamp)), v.stamp_value);
  assert.ok(v.stamp_value >= v.stamp_cost);
  // §8.4: the stamp put on the message as packed gives the same bytes.
  assert.equal(hex(withStamp(await repack(v), unhex(v.stamp)).packed), v.packed);
});

test('message_ticket_stamped (§8.2)', async () => {
  const v = V.message_ticket_stamped;
  const stamp = await ticketStamp(unhex(v.ticket), unhex(v.hash));
  assert.equal(hex(stamp), v.stamp);
  const { read } = await checkMessage(v, { stamp });
  assert.equal(hex(read.stamp), v.stamp);
  assert.equal(hex(withStamp(await repack(v), stamp).packed), v.packed, 'the ticket stamp put on the message as packed (§8.4)');
});

test('message_stamped_goes_direct (§8.4)', async () => {
  const v = V.message_stamped_goes_direct;
  const { made } = await checkMessage(v, { stamp: unhex(v.stamp) });
  const plain = await repack(v);
  assert.equal(plain.contentSize, v.content_size_without_stamp);
  assert.ok(plain.contentSize <= MAX_OPPORTUNISTIC_CONTENT, 'without its stamp it would go opportunistically');
  assert.equal(plain.representation, 'opportunistic');
  const stamped = withStamp(plain, unhex(v.stamp));
  assert.equal(hex(stamped.packed), v.packed);
  assert.equal(stamped.contentSize, v.content_size_without_stamp + 34, 'a 32-byte stamp adds 34 bytes');
  assert.equal(stamped.representation, v.representation, 'with it, it goes directly as a link packet');
  assert.equal(made.representation, v.representation);
  assert.equal(v.method, 'direct');
  assert.equal(v.desired_method, 'opportunistic');
  const block = await workblock(unhex(v.hash), v.workblock_rounds);
  assert.equal(hex(await sha256(block)), v.workblock_sha256);
  assert.ok((await stampValue(block, unhex(v.stamp))) >= v.stamp_cost);
});

test('message_propagated (§6.3, §7.3, §8.3)', async () => {
  const v = V.message_propagated;
  const { made } = await checkMessage(v);
  const data = unhex(v.lxmf_data);
  const random = [unhex(v.ephemeral_private_key), data.subarray(16 + 32, 16 + 48)];
  const bob = await id('bob');
  const bobPublic = await Identity.fromPublicKey(bob.publicKey);
  const ours = await lxmfData(made, bobPublic, { random: (n) => random.shift() });
  assert.equal(hex(ours), v.lxmf_data);
  const tid = await transientIdOf(ours);
  assert.equal(hex(tid), v.transient_id);
  // The stamp: 1,000 rounds of the transient id; its value, and that it meets the cost.
  assert.equal(v.propagation_workblock_rounds, PROPAGATION_STAMP_ROUNDS);
  const block = await workblock(tid, PROPAGATION_STAMP_ROUNDS);
  assert.equal(await stampValue(block, unhex(v.propagation_stamp)), v.propagation_stamp_value);
  assert.ok(digestMeetsCost(await sha256(bytes.concat(block, unhex(v.propagation_stamp))), v.propagation_stamp_cost));
  assert.equal(hex(packUpload(v.upload_time, [bytes.concat(ours, unhex(v.propagation_stamp))])), v.upload);
  // The recipient's side: fetched, it opens to the packed message.
  assert.equal(hex(await openLxmfData(data, await deliveryOf('bob'), bob)), v.packed);
  assert.equal(await openLxmfData(data, await deliveryOf('alice'), bob), null, 'it must start with our own hash');
});

test('propagation_get (§7.5)', async () => {
  const v = V.propagation_get;
  const tid = unhex(V.message_propagated.transient_id);
  assert.equal(v.path, GET_PATH);
  assert.equal(hex(await pathHashOf(GET_PATH)), v.path_hash);
  assert.equal(hex(msgpack.encode(listRequest())), v.list_request);
  assert.equal(hex(msgpack.encode([[tid], [], 1000])), v.get_request, "a stock client's request");
  assert.equal(hex(msgpack.encode(getOneRequest(tid))), v.get_one_request_web_client);
  assert.equal(hex(msgpack.encode(purgeRequest([tid]))), v.purge_request);
  assert.deepEqual(readGetAnswer(msgpack.decode(unhex(v.list_answer))).items.map(hex), [hex(tid)]);
  const answer = readGetAnswer(msgpack.decode(unhex(v.get_answer)));
  assert.equal(hex(answer.items[0]), V.message_propagated.lxmf_data, 'the LXMF data, without its stamp');
  assert.deepEqual(v.errors, { no_identity: NodeError.NO_IDENTITY, no_access: NodeError.NO_ACCESS, invalid_stamp: NodeError.INVALID_STAMP });
  assert.equal(readGetAnswer(NodeError.NO_IDENTITY).error, 0xf0);
  assert.equal(isUploadRefusal(unhex(v.upload_refusal)), true);
  assert.equal(isUploadRefusal(msgpack.encode([0xf0])), false);
});
