// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// One browser, for browser_check.test.js: this process's WebCrypto, storage
// and module loading set up as the mode says, then lib/browser_check.js
// loaded as a page loads it. Prints one line of JSON: whether the browser is
// ready, what stops it, where the curves come from, whether anything under
// lib/reticulum/vendor/ was imported, and every touch of storage.
//
//   node switch-tests/browser_check_child.mjs <mode>
//
// Modes: webcrypto, no-curves, no-ed25519, no-x25519, unloadable,
// unreadable, no-subtle, not-secure.

import { registerHooks } from 'node:module';

const mode = process.argv[2];
const imported = [];
const touched = [];

// Storage that says when it is touched at all.
const watched = (name) => new Proxy({}, { get: (_, key) => { touched.push(`${name}.${String(key)}`); return undefined; } });
globalThis.localStorage = watched('localStorage');
globalThis.indexedDB = watched('indexedDB');

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (mode === 'unloadable' && specifier.includes('/vendor/noble-curves/ed25519.js')) throw new Error('the server answered 404');
    const result = nextResolve(specifier, context);
    if (result.url.includes('/lib/reticulum/vendor/')) imported.push(result.url.slice(result.url.indexOf('/lib/reticulum/vendor/') + 1));
    return result;
  },
  load(url, context, nextLoad) {
    // A library this engine cannot read.
    if (mode === 'unreadable' && url.endsWith('/vendor/noble-curves/ed25519.js')) return { format: 'module', source: 'export const x25519 = 0n +;', shortCircuit: true };
    return nextLoad(url, context);
  },
});

// WebCrypto refusing curves the way a browser without them does.
function refuse(...names) {
  const subtle = globalThis.crypto.subtle;
  const refused = new Set(names.map((n) => n.toLowerCase()));
  const nameOf = (a) => String(typeof a === 'string' ? a : a?.name ?? '').toLowerCase();
  const at = { importKey: (a) => nameOf(a[2]), generateKey: (a) => nameOf(a[0]), deriveBits: (a) => nameOf(a[0]), sign: (a) => nameOf(a[0]), verify: (a) => nameOf(a[0]), exportKey: (a) => nameOf(a[1]?.algorithm) };
  for (const [method, algorithmOf] of Object.entries(at)) {
    const real = subtle[method].bind(subtle);
    subtle[method] = async (...args) => {
      if (refused.has(algorithmOf(args))) throw new DOMException(`Unrecognized algorithm name: ${algorithmOf(args)}`, 'NotSupportedError');
      return real(...args);
    };
  }
}

if (mode === 'no-curves' || mode === 'unloadable' || mode === 'unreadable') refuse('X25519', 'Ed25519');
if (mode === 'no-ed25519') refuse('Ed25519');
if (mode === 'no-x25519') refuse('X25519');
if (mode === 'no-subtle' || mode === 'not-secure') {
  const real = globalThis.crypto;
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: { getRandomValues: (a) => real.getRandomValues(a) } });
  if (mode === 'not-secure') globalThis.isSecureContext = false;
}

const { browserReady, whatStops } = await import('../lib/browser_check.js');
const ready = await browserReady;
const stop = await whatStops();
let curves = null;
if (ready) curves = await (await import('../lib/reticulum/crypto.js')).curves();
process.stdout.write(`${JSON.stringify({ ready, stop, curves, imported: [...new Set(imported)].sort(), touched })}\n`);
