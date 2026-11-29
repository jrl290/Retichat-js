// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The web client's own ratchets, kept as this client has always kept them:
// in stock RNS's ratchet file, a msgpack map of `signature` and `ratchets`,
// in that order, `ratchets` being the msgpack list of the private keys
// (newest first) and `signature` the identity's signature of that list's
// bytes (seen from stock RNS 1.5.2 as a black box, the fixture
// switch-tests/fixtures/stock_ratchet_file.json). lib/reticulum keeps the
// same list and signature as `keys` and `signature` (ratchets.js; its
// RETICULUM_BEHAVIOUR.md §4.3 leaves the form to each implementation), so
// the stored bytes are re-keyed on the way in and out: what was stored
// before the switch is read as it is, and what is stored after it is still
// RNS's file.

import * as msgpack from './reticulum/msgpack.js';

function rekeyed(bytes, from, order) {
  let outer;
  try {
    outer = msgpack.decode(bytes);
  } catch {
    return bytes;
  }
  if (!(outer instanceof Map) || !(outer.get(from) instanceof Uint8Array)) return bytes;
  const keys = outer.get(from);
  const signature = outer.get('signature');
  return msgpack.encode(new Map(order(keys, signature)));
}

/** A ratchet store as lib/reticulum reads it, from the stored bytes (RNS's
 *  file); bytes in any other form as they are, for lib/reticulum to refuse. */
export function asLibraryRatchetStore(bytes) {
  return rekeyed(bytes, 'ratchets', (keys, signature) => [['keys', keys], ['signature', signature]]);
}

/** The bytes to store (RNS's file), from lib/reticulum's ratchet store;
 *  bytes in any other form as they are. */
export function asStockRatchetFile(bytes) {
  return rekeyed(bytes, 'keys', (keys, signature) => [['signature', signature], ['ratchets', keys]]);
}
