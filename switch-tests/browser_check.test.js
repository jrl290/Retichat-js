// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// lib/browser_check.js (LXMF_BEHAVIOUR.md §11.2): where WebCrypto lacks
// X25519 or Ed25519, the small library (lib/reticulum/vendor/) is loaded and
// the browser is ready; where it has both, the library is never imported;
// where the library cannot be loaded, or cannot be read, or there is no
// WebCrypto, the browser is not ready and the check says why. Storage is
// never touched. Each browser is its own process (browser_check_child.mjs),
// since where the curves come from is worked out once per process.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const child = fileURLToPath(new URL('./browser_check_child.mjs', import.meta.url));
const run = (mode) => JSON.parse(execFileSync(process.execPath, [child, mode], { encoding: 'utf8' }).trim().split('\n').pop());

const LIBRARY_FILES = [
  'lib/reticulum/vendor/noble-curves/abstract/curve.js',
  'lib/reticulum/vendor/noble-curves/abstract/edwards.js',
  'lib/reticulum/vendor/noble-curves/abstract/hash-to-curve.js',
  'lib/reticulum/vendor/noble-curves/abstract/modular.js',
  'lib/reticulum/vendor/noble-curves/abstract/montgomery.js',
  'lib/reticulum/vendor/noble-curves/ed25519.js',
  'lib/reticulum/vendor/noble-curves/utils.js',
  'lib/reticulum/vendor/noble-hashes/_md.js',
  'lib/reticulum/vendor/noble-hashes/_u64.js',
  'lib/reticulum/vendor/noble-hashes/crypto.js',
  'lib/reticulum/vendor/noble-hashes/sha2.js',
  'lib/reticulum/vendor/noble-hashes/utils.js',
];

test('WebCrypto with both curves: ready, both from WebCrypto, the library never imported, storage untouched', () => {
  assert.deepEqual(run('webcrypto'), { ready: true, stop: null, curves: { x25519: 'webcrypto', ed25519: 'webcrypto' }, imported: [], touched: [] });
});

test('WebCrypto without the curves: the library is loaded, and the browser is ready; storage untouched', () => {
  assert.deepEqual(run('no-curves'), { ready: true, stop: null, curves: { x25519: 'library', ed25519: 'library' }, imported: LIBRARY_FILES, touched: [] });
  assert.deepEqual(run('no-ed25519'), { ready: true, stop: null, curves: { x25519: 'webcrypto', ed25519: 'library' }, imported: LIBRARY_FILES, touched: [] });
  assert.deepEqual(run('no-x25519'), { ready: true, stop: null, curves: { x25519: 'library', ed25519: 'webcrypto' }, imported: LIBRARY_FILES, touched: [] });
});

test('the library cannot be loaded: not ready, and the check says so and why; storage untouched', () => {
  const result = run('unloadable');
  assert.equal(result.ready, false);
  assert.match(result.stop.notLoaded, /^this browser's WebCrypto lacks X25519 and Ed25519, and the library for it could not be loaded from \S+\/lib\/reticulum\/vendor\/noble-curves\/ed25519\.js: the server answered 404$/);
  assert.equal(result.stop.code, undefined, 'the library, not the code that loads it');
  assert.deepEqual(result.touched, []);
});

test('a library this browser cannot read: too old to run; storage untouched', () => {
  const result = run('unreadable');
  assert.equal(result.ready, false);
  assert.match(result.stop.tooOld, /^This browser can't read the library Retichat needs for its cryptography \(.+\)\.$/);
  assert.deepEqual(result.touched, []);
});

test('no WebCrypto: too old to run, or not a secure page; storage untouched', () => {
  assert.deepEqual(run('no-subtle'), { ready: false, stop: { tooOld: 'This browser has no WebCrypto, the cryptography Retichat is built on.' }, curves: null, imported: [], touched: [] });
  assert.deepEqual(run('not-secure'), { ready: false, stop: { notSecure: 'The browser keeps its cryptography from pages that are not served securely.' }, curves: null, imported: [], touched: [] });
});
