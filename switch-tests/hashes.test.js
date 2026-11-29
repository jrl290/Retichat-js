// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// lib/hashes.js gives at once what lib/reticulum gives through WebCrypto.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity } from '../lib/reticulum/index.js';
import { sha256 as webSha256, systemRandom } from '../lib/reticulum/crypto.js';
import { destinationHashFor, nameHashOf } from '../lib/reticulum/names.js';
import { toHex } from '../lib/reticulum/bytes.js';
import { sha256, truncatedHash, nameHash, identityHash, destinationHash, addressOf, addressHexOf } from '../lib/hashes.js';

test('SHA-256 at once is SHA-256 (FIPS 180-4), for every length around the block edges', async () => {
  assert.equal(toHex(sha256(new Uint8Array(0))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(toHex(sha256(new TextEncoder().encode('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (let n = 0; n <= 200; n++) {
    const bytes = systemRandom(n);
    assert.equal(toHex(sha256(bytes)), toHex(await webSha256(bytes)), `${n} bytes`);
  }
  const big = systemRandom(100000);
  assert.equal(toHex(sha256(big)), toHex(await webSha256(big)));
});

test('names, identities and addresses match lib/reticulum', async () => {
  const id = await Identity.create();
  assert.equal(toHex(nameHash('lxmf.delivery')), toHex(await nameHashOf('lxmf.delivery')));
  assert.equal(toHex(identityHash(id.publicKey)), id.hashHex);
  assert.equal(toHex(truncatedHash(id.publicKey)), id.hashHex);
  for (const name of ['lxmf.delivery', 'lxmf.propagation', 'rfed.link', 'rfed.notify', ['rfed', 'link']]) {
    assert.equal(toHex(destinationHash(name, id.hash)), toHex(await destinationHashFor(name, id)), String(name));
    assert.equal(toHex(addressOf(id.publicKey, name)), toHex(await destinationHashFor(name, id)));
    assert.equal(addressHexOf(id.publicKey, name), toHex(await destinationHashFor(name, id)));
  }
  assert.equal(toHex(destinationHash('rnstransport.path.request')), toHex(await destinationHashFor('rnstransport.path.request')));
});
