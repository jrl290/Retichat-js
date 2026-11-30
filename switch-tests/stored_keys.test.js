// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// A load failure never erases or replaces a stored key (James, 2026-11-30):
// lib/stored_keys.js opens a stored private key and writes nothing, and the
// Distro identity's load (lib/distro.js) leaves a key that does not open as
// it is and says why. Also lib/browser_check.js's check of WebCrypto. The
// page itself, in a browser without Ed25519 and X25519, is pinned by
// browser_support_page.test.mjs.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { toHex } from '../lib/reticulum/bytes.js';
import { Identity } from '../lib/reticulum/identity.js';
import { openStoredKey } from '../lib/stored_keys.js';
import { missingCryptography } from '../lib/browser_check.js';
import DistroManager from '../lib/distro.js';

// WebCrypto without Ed25519 and X25519, as in an older browser: those two
// refused with NotSupportedError, everything else as it is.
function withoutCurves() {
  const subtle = globalThis.crypto.subtle;
  const curve = (alg) => /^(ed25519|x25519)$/i.test(typeof alg === 'string' ? alg : alg?.name ?? '');
  const at = { generateKey: 0, importKey: 2, sign: 0, verify: 0, deriveBits: 0, deriveKey: 0 };
  const real = {};
  for (const [name, i] of Object.entries(at)) {
    real[name] = subtle[name];
    Object.defineProperty(subtle, name, {
      configurable: true,
      writable: true,
      value: (...args) => (curve(args[i]) ? Promise.reject(new DOMException('The algorithm is not supported', 'NotSupportedError')) : real[name].apply(subtle, args)),
    });
  }
  return () => {
    for (const name of Object.keys(at)) delete subtle[name];
  };
}

// A localStorage that records every write.
function storage(entries = {}) {
  const map = new Map(Object.entries(entries));
  const writes = [];
  return {
    writes,
    snapshot: () => Object.fromEntries(map),
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => { writes.push(['set', k]); map.set(k, String(v)); },
    removeItem: (k) => { writes.push(['remove', k]); map.delete(k); },
    clear: () => { writes.push(['clear']); map.clear(); },
    key: (i) => [...map.keys()][i] ?? null,
    get length() { return map.size; },
  };
}

function useStorage(fake) {
  const before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, writable: true, value: fake });
  return () => {
    if (before) Object.defineProperty(globalThis, 'localStorage', before);
    else delete globalThis.localStorage;
  };
}

test('a stored key opens; nothing stored is none; what is not a key, or a key the browser cannot load, gives why', async () => {
  const identity = await Identity.create();
  const hex = toHex(identity.privateKey);
  const opened = await openStoredKey(hex);
  assert.equal(opened.identity.hashHex, identity.hashHex);
  assert.equal((await openStoredKey(hex.toUpperCase())).identity.hashHex, identity.hashHex, 'either case of hex');
  assert.deepEqual(await openStoredKey(null), { none: true });
  assert.deepEqual(await openStoredKey(undefined), { none: true });
  for (const bad of ['', 'zz'.repeat(64), hex.slice(2), `${hex}00`, 42, { hex }]) {
    const result = await openStoredKey(bad);
    assert.match(result.why, /not a private key of 128 hex characters/, JSON.stringify(bad));
    assert.equal(result.identity, undefined);
  }
  const restore = withoutCurves();
  try {
    const result = await openStoredKey(hex);
    assert.equal(result.identity, undefined);
    assert.match(result.why, /not supported/);
  } finally {
    restore();
  }
});

test("the Distro identity's load writes nothing when the key stored does not open, leaves it byte for byte, and says why", async () => {
  const good = toHex((await Identity.create()).privateKey);
  const cases = [
    ['not hex', 'zz'.repeat(64), /not a private key/],
    ['the wrong length', good.slice(4), /not a private key/],
    ['empty', '', /not a private key/],
  ];
  for (const [what, stored, why] of cases) {
    const fake = storage({ retichat_distro_identity: stored, retichat_identity_private_key: JSON.stringify(good) });
    const before = fake.snapshot();
    const restore = useStorage(fake);
    try {
      DistroManager._identity = null;
      await DistroManager.init();
      assert.equal(DistroManager.has, false, what);
      assert.match(DistroManager.loadError, why, what);
      assert.deepEqual(fake.writes, [], `${what}: nothing written`);
      assert.deepEqual(fake.snapshot(), before, `${what}: byte for byte`);
    } finally {
      restore();
    }
  }
  // A good key in a browser that cannot load it: the same.
  const fake = storage({ retichat_distro_identity: good });
  const restore = useStorage(fake);
  const noCurves = withoutCurves();
  try {
    DistroManager._identity = null;
    await DistroManager.init();
    assert.equal(DistroManager.has, false);
    assert.match(DistroManager.loadError, /not supported/);
    assert.deepEqual(fake.writes, []);
    assert.equal(fake.getItem('retichat_distro_identity'), good);
  } finally {
    noCurves();
    restore();
  }
  // And one that opens: loaded, no error, still nothing written.
  const fine = storage({ retichat_distro_identity: good });
  const restoreFine = useStorage(fine);
  try {
    DistroManager._identity = null;
    await DistroManager.init();
    assert.equal(DistroManager.has, true);
    assert.equal(DistroManager.loadError, null);
    assert.deepEqual(fine.writes, []);
  } finally {
    DistroManager._identity = null;
    restoreFine();
  }
});

test('the browser check finds what WebCrypto lacks of Ed25519 and X25519', async () => {
  assert.deepEqual(await missingCryptography(), [], 'Node has both');
  const restore = withoutCurves();
  try {
    assert.deepEqual(await missingCryptography(), ['Ed25519', 'X25519']);
  } finally {
    restore();
  }
});
