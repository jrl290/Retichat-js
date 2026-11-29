// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The ratchet store keeps stock RNS's ratchet file (lib/ratchet_store.js),
// checked against one stock RNS 1.5.2 wrote (fixtures/stock_ratchet_file.json).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Identity } from '../lib/reticulum/identity.js';
import { fromHex, toHex } from '../lib/reticulum/bytes.js';
import { openRatchetStore, sealRatchetStore } from '../lib/reticulum/ratchets.js';
import { asLibraryRatchetStore, asStockRatchetFile } from '../lib/ratchet_store.js';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/stock_ratchet_file.json', import.meta.url), 'utf8'));

test('a ratchet file stock RNS wrote opens in lib/reticulum, its keys and order kept', async () => {
  const identity = await Identity.fromPrivateKey(fromHex(fixture.identityPrivateKey));
  const keys = await openRatchetStore(identity, asLibraryRatchetStore(fromHex(fixture.file)));
  assert.ok(keys, 'the store opens and its signature holds');
  assert.deepEqual(keys.map(toHex), fixture.ratchetPrivateKeys);
});

test("lib/reticulum's store is stored as stock RNS's file, byte for byte", async () => {
  const identity = await Identity.fromPrivateKey(fromHex(fixture.identityPrivateKey));
  const sealed = await sealRatchetStore(identity, fixture.ratchetPrivateKeys.map(fromHex));
  assert.equal(toHex(asStockRatchetFile(sealed)), fixture.file);
});

test('the two forms go back and forth; bytes in neither form are left as they are', async () => {
  const identity = await Identity.fromPrivateKey(fromHex(fixture.identityPrivateKey));
  const sealed = await sealRatchetStore(identity, fixture.ratchetPrivateKeys.map(fromHex));
  assert.equal(toHex(asLibraryRatchetStore(asStockRatchetFile(sealed))), toHex(sealed));
  const junk = Uint8Array.of(1, 2, 3);
  assert.equal(asLibraryRatchetStore(junk), junk);
  assert.equal(asStockRatchetFile(junk), junk);
  assert.equal(await openRatchetStore(identity, asLibraryRatchetStore(junk)), null);
});
