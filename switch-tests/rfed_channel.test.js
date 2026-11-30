// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// lib/rfed_channel.js: the Channel identity, a post packed and read, the
// checks a post must pass, and a post's stamp (RFed/spec/Channel.md,
// RFed.md §4.2).

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity } from '../lib/reticulum/index.js';
import { concat, fromHex, toHex, utf8 } from '../lib/reticulum/bytes.js';
import * as msgpack from '../lib/reticulum/msgpack.js';
import { sha256 } from '../lib/hashes.js';
import { stampValue, workblock } from '../lib/lxmf/stamps.js';
import { StampMaker } from '../lib/lxmf/stamp_maker.js';
import { channelIdentity, channelHash, channelDeliveryHash, channelLxmPack, channelLxmUnpack, channelComputeStamp, CHANNEL_POST_REFUSED } from '../lib/rfed_channel.js';
import { ABSENT, CLEAR, nameState } from '../lib/display_name.js';

// From stock RNS 1.5.2's public API: RNS.Identity.from_bytes(seed + seed), its
// hash, and RNS.Destination.hash(identity, "lxmf", "delivery"), seed = SHA-256(name).
const STOCK = {
  general: ['fbed9388b2ea214de50e4c53b24859e0', '621e7c0df7a61102791bb2198157a803'],
  test: ['a166324ac82fcce7a531a0d06785bf1a', '6e3fc0fe2fc26724aea388aebf1d6585'],
  Retichat: ['b8fdd082529c6e3cce8fd96728fa14e1', 'd25107960eda0f853161d6f104d779c2'],
  'café ☕': ['67b8e03be4107202aa6d430b8e8cd2be', 'f0bc77508eef3c9fa1b673527e6ad983'],
};

test('a name gives the channel hash and the Channel delivery address stock RNS gives', async () => {
  for (const [name, [hash, delivery]] of Object.entries(STOCK)) {
    assert.equal(toHex(await channelHash(name)), hash, name);
    assert.equal(toHex((await channelIdentity(name)).hash), hash, name);
    assert.equal(toHex(await channelDeliveryHash(name)), delivery, name);
  }
});

test('a post packed is read back: its source bound to its key, its signature checked, its name state kept', async () => {
  const poster = await Identity.create();
  for (const state of [ABSENT, CLEAR, nameState('Alice')]) {
    const { wire, tsMs } = await channelLxmPack('general', poster, 'hello channel', state, 1790000000123);
    assert.equal(tsMs, 1790000000123);
    assert.equal(toHex(wire.subarray(0, 16)), STOCK.general[0], 'the channel hash leads the post');
    const read = await channelLxmUnpack('general', wire);
    assert.equal(read.content, 'hello channel');
    assert.equal(read.tsMs, 1790000000123);
    assert.equal(read.signatureValidated, true);
    assert.equal(toHex(read.senderPubKey), toHex(poster.publicKey));
    assert.deepEqual(read.displayName, state);
  }
  // Another channel's name does not open it.
  const { wire } = await channelLxmPack('general', poster, 'x');
  assert.equal(await channelLxmUnpack('test', wire), null);
});

test('a post fails the key binding, a bad signature, or a payload refused whole', async () => {
  const poster = await Identity.create();
  const other = await Identity.create();
  const { identity: channel, hash } = await channelIdentity('general');
  const delivery = await channelDeliveryHash('general');
  const build = async ({ key = poster.publicKey, source, signWith = poster, payload }) => {
    const hashed = concat(delivery, source, payload);
    const signature = await signWith.sign(concat(hashed, sha256(hashed)));
    const plaintext = concat(utf8('RTID'), key, source, signature, payload);
    return concat(hash, await channel.encrypt(plaintext));
  };
  const addressOf = async (id) => (await import('../lib/hashes.js')).addressOf(id.publicKey, 'lxmf.delivery');
  const good = msgpack.encode([msgpack.float64(1), new Uint8Array(0), utf8('x'), new Map()]);
  // Claims another's source: rejected before anything else.
  assert.equal(await channelLxmUnpack('general', await build({ source: await addressOf(other), payload: good })), null);
  // Signed by another key.
  assert.equal(await channelLxmUnpack('general', await build({ source: await addressOf(poster), signWith: other, payload: good })), null);
  // A repeated key: refused whole.
  const repeated = concat(fromHex('94'), msgpack.encode(msgpack.float64(1)), fromHex('c400c40178'), fromHex('82' + '01c0' + '01c0'));
  assert.equal(await channelLxmUnpack('general', await build({ source: await addressOf(poster), payload: repeated })), CHANNEL_POST_REFUSED);
  // And the good one reads.
  assert.equal((await channelLxmUnpack('general', await build({ source: await addressOf(poster), payload: good }))).content, 'x');
});

test("a post's stamp: LXMF's workblock over SHA-256(channel | post), 16 rounds, worth at least the cost", async () => {
  const material = concat(fromHex(STOCK.general[0]), utf8('a post'));
  assert.equal(await channelComputeStamp(material, 0), null);
  const stamp = await channelComputeStamp(material, 8);
  assert.equal(stamp.length, 32);
  assert.ok((await stampValue(await workblock(sha256(material), 16), stamp)) >= 8);
  // Made by a StampMaker when one is given (in the browser, off the page): the same rule.
  const asked = [];
  const maker = new StampMaker({ worker: () => null });
  const make = maker.make.bind(maker);
  maker.make = (m, cost, rounds) => {
    asked.push([toHex(m), cost, rounds]);
    return make(m, cost, rounds);
  };
  const made = await channelComputeStamp(material, 8, { maker });
  assert.deepEqual(asked, [[toHex(sha256(material)), 8, 16]]);
  assert.equal(made.length, 32);
  assert.ok((await stampValue(await workblock(sha256(material), 16), made)) >= 8);
});

test('a post\'s stamp made by a StampMaker hands onMaking its handle: when its work starts, and a cancel that stops it (LXMF_BEHAVIOUR.md §8.5)', async () => {
  const { StampMaker } = await import('../lib/lxmf/stamp_maker.js');
  const Rfed = await import('../lib/rfed.js');
  const maker = new StampMaker({ worker: () => null });
  const channel = Buffer.alloc(16, 1);
  let handle = null;
  const made = await Rfed.postStamp(channel, Buffer.from('a post'), 6, { maker, onMaking: (m) => { handle = m; } });
  assert.equal(made.length, 32);
  assert.ok(typeof (await handle.started) === 'number');
  let cancelHandle = null;
  const dear = Rfed.postStamp(channel, Buffer.from('a dear post'), 40, { maker, onMaking: (m) => { cancelHandle = m; } });
  await cancelHandle.started;
  assert.equal(cancelHandle.cancel('its stamp was cancelled'), true);
  await assert.rejects(dear, { code: 'cancelled', message: 'its stamp was cancelled' });
});
