// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The web client's own modules in lib/, moved off lib/rns onto lib/reticulum,
// lib/lxmf and lib/hashes.js: what each now computes, checked against
// lib/reticulum's own answers.

import { test } from 'node:test';
import assert from 'node:assert/strict';

// distro.js keeps its key in localStorage.
const kept = new Map();
globalThis.localStorage = {
  getItem: (k) => (kept.has(k) ? kept.get(k) : null),
  setItem: (k, v) => kept.set(k, String(v)),
  removeItem: (k) => kept.delete(k),
};

const { Identity } = await import('../lib/reticulum/index.js');
const { destinationHashFor, nameHashOf } = await import('../lib/reticulum/names.js');
const { pathHashOf } = await import('../lib/reticulum/requests.js');
const { toHex, fromHex, concat } = await import('../lib/reticulum/bytes.js');
const msgpack = await import('../lib/reticulum/msgpack.js');
const { packMessage, readMessage } = await import('../lib/lxmf/message.js');
const Rfed = await import('../lib/rfed.js');
const { default: DistroManager } = await import('../lib/distro.js');
const { sealForSync } = await import('../lib/distro_sync.js');
const { deliveryHashOf, boundSenderKey, packedMessage } = await import('../lib/group_status.js');
const { digestHex, EMPTY_DIGEST, clean, cleanAnnounce, announceNameFromAppData } = await import('../lib/display_name.js');
const { estimatePackedSize } = await import('../lib/attachment_limits.js');
const { channelSyncFields, readChannelSync } = await import('../lib/channel_sync.js');

test('rfed.js: addresses, path hashes and the forms, on the new code', async () => {
  const node = await Identity.create();
  assert.equal(Rfed.linkAddress(node.hash), toHex(await destinationHashFor('rfed.link', node)));
  assert.equal(Rfed.propagationAddress(node.hashHex), toHex(await destinationHashFor('lxmf.propagation', node)));
  assert.equal(Rfed.distroAddress(node.hash), toHex(await destinationHashFor('lxmf.delivery', node)));
  for (const path of [Rfed.PATH.CHANNEL_DELIVERY, Rfed.PATH.LXMF_DELIVERY]) assert.equal(Rfed.pushPath(await pathHashOf(path)), path);
  assert.equal(Rfed.pushPath(await pathHashOf('/hello')), null);
  assert.equal(toHex(Rfed.hello(true)), '92c3c0');
  assert.equal(toHex(Rfed.hello(false, 300)), '92c2cd012c');
  const read = Rfed.readHello(msgpack.decode(msgpack.encode([true, [], [], [], [], 0, null])));
  assert.equal(read.ok, true);
  assert.equal(toHex(Rfed.decode(Rfed.channelPull(new Uint8Array(16).fill(1)))), '01'.repeat(16));
  assert.equal(toHex(Rfed.lxmfDeliveryNameHash()), toHex(await nameHashOf('lxmf.delivery')));
});

test("rfed.js: the Distro's registration signature and announce, signed asynchronously", async () => {
  const distro = await Identity.create();
  const device = await Identity.create();
  const signature = await Rfed.distroRegistrationSignature(distro, device.publicKey);
  assert.equal(await distro.verify(device.publicKey, signature), true);
  const appData = msgpack.encode([null, null, [0xd0]]);
  const data = await Rfed.distroAnnounceData(distro, { appData, nowMs: 1790000000000, random: new Uint8Array(5).fill(9) });
  // public key | name hash | random hash | signature | app data
  assert.equal(toHex(data.subarray(0, 64)), toHex(distro.publicKey));
  const head = data.subarray(0, 84);
  const sig = data.subarray(84, 148);
  assert.equal(toHex(data.subarray(148)), toHex(appData));
  const address = fromHex(Rfed.distroAddress(distro.hash));
  assert.equal(await distro.verify(concat(address, head, appData), sig), true);
});

test('distro.js: a Distro identity made, saved, loaded and exported', async () => {
  const hash = await DistroManager.generate();
  assert.equal(hash, DistroManager.hash);
  const hex = DistroManager.exportHex();
  assert.equal(hex.length, 128);
  const address = DistroManager.lxmfDeliveryHash;
  DistroManager._identity = null;
  await DistroManager.init();
  assert.equal(DistroManager.hash, hash, 'loaded from what was saved');
  assert.equal(DistroManager.lxmfDeliveryHash, address);
  assert.equal(address, toHex(await destinationHashFor('lxmf.delivery', DistroManager.identity)));
  assert.equal(await DistroManager.importUri(DistroManager.exportUri()), hash);
  assert.match(DistroManager.exportLxmaUri(), new RegExp(`^lxma://${address}:[0-9a-f]{128}$`));
  DistroManager.forget();
  assert.equal(DistroManager.has, false);
});

test('distro_sync.js: a message to the Distro sealed to it once', async () => {
  const distro = await Identity.create();
  const message = await packMessage({ source: distro, destinationHash: await destinationHashFor('lxmf.delivery', distro), sourceHash: await destinationHashFor('lxmf.delivery', distro), timestamp: 1, content: 'to my Distro' });
  const { sealed } = await sealForSync(distro, message.packed);
  assert.equal(toHex(sealed.subarray(0, 16)), toHex(message.destinationHash));
  const opened = await distro.decrypt(sealed.subarray(16));
  assert.equal(toHex(opened.plaintext), toHex(message.withoutDestination));
  await assert.rejects(sealForSync(await Identity.fromPublicKey(distro.publicKey), message.packed), /no private key/);
});

test('group_status.js: addresses at once, a bound key, a received message as it came', async () => {
  const member = await Identity.create();
  const address = toHex(await destinationHashFor('lxmf.delivery', member));
  assert.equal(deliveryHashOf(member.publicKey), address);
  const keys = new Map([[address, Buffer.from(member.publicKey).toString('base64')]]);
  assert.equal(toHex(boundSenderKey(keys, address)), toHex(member.publicKey));
  assert.equal(boundSenderKey(new Map([[address, Buffer.from((await Identity.create()).publicKey).toString('base64')]]), address), null);
  const message = await packMessage({ source: member, destinationHash: new Uint8Array(16).fill(3), sourceHash: fromHex(address), timestamp: 1, content: 'accept' });
  const received = await readMessage(message.packed);
  assert.equal(toHex(packedMessage(received)), toHex(message.packed));
});

test('display_name.js: hashes at once, and the cleaning', () => {
  assert.equal(digestHex(''), EMPTY_DIGEST);
  assert.equal(clean('  Alice \u0000 Smith  '), 'Alice Smith');
  assert.equal(cleanAnnounce('anonymous PEER'), null);
  assert.equal(announceNameFromAppData(msgpack.encode([new TextEncoder().encode('Bob'), null, []])), 'Bob');
  assert.equal(announceNameFromAppData(msgpack.encode(['Bob', null, []])), 'Bob', 'a str too');
});

test('attachment_limits.js and channel_sync.js pack with the new msgpack', () => {
  const small = estimatePackedSize('hi', []);
  const big = estimatePackedSize('hi', [{ name: 'a.bin', bytes: new Uint8Array(1000) }]);
  assert.ok(big - small >= 1000);
  const fields = channelSyncFields('join', 'general', 1790000000000, 'ab'.repeat(16));
  const payload = msgpack.encode([msgpack.float64(1), new Uint8Array(0), new Uint8Array(0), fields]);
  const read = readChannelSync(payload);
  assert.ok(read, 'read back');
});
