// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// lib/msgpack_keys.js, moved out of lib/rns onto lib/reticulum's msgpack:
// it refuses what lib/lxmf/payload.js refuses (LXMF_BEHAVIOUR.md §2), with
// its reasons, and reads a fields map as the phones key it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { fromHex, concat } from '../lib/reticulum/bytes.js';
import * as msgpack from '../lib/reticulum/msgpack.js';
import { checkPayload, PayloadRefused } from '../lib/lxmf/payload.js';
import { refusal, refuseAsPython, isRefusal, phoneKeyedFields, NESTING_MAX_DEPTH } from '../lib/msgpack_keys.js';

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, '..', 'vectors', 'lxmf_vectors.json'), 'utf8')).vectors;
const h = fromHex;
const payload = (fields) => concat(h('94'), msgpack.encode(msgpack.float64(1)), h('c4 00'.replace(' ', '')), h('c400'), fields);
const refusedByLxmf = (bytes) => {
  try {
    checkPayload(bytes);
    return false;
  } catch (e) {
    if (e instanceof PayloadRefused) return true;
    throw e;
  }
};

test('the nesting vectors: refused as lib/lxmf refuses them, at the same limit', () => {
  assert.equal(NESTING_MAX_DEPTH, V.payload_nesting.limit);
  for (const c of V.payload_nesting.cases) {
    const p = h(c.packed).subarray(96);
    const r = refusal(p);
    assert.equal(r !== null, c.refused, c.what);
    if (r) assert.equal(r.reason, 'too_deep', c.what);
    assert.equal(refusedByLxmf(p), c.refused, c.what);
  }
});

test('key rules: the same verdicts as lib/lxmf, with reasons', () => {
  const twoKeys = (k1, k2) => payload(concat(h('82'), k1, h('c0'), k2, h('c0')));
  const cases = [
    [twoKeys(h('01'), h('cc01')), 'repeated_key'],
    [twoKeys(h('c3'), h('01')), 'repeated_key'],
    [twoKeys(h('cb7ff8000000000000'), h('cb7ff8000000000000')), null], // NaN equals no key
    [twoKeys(h('a161'), h('c40161')), null], // a str never equals a bin
    [twoKeys(h('9101'), h('9101')), null], // an array key is never compared
    [payload(h('81' + '80' + 'c0')), 'unhashable_key'], // a map as a key
    [payload(h('81' + '919180' + 'c0')), 'unhashable_key'], // an array key holding a map
    [twoKeys(h('d6ff000003e8'), h('d7ff00000000000003e8')), 'repeated_key'], // one instant
  ];
  for (const [bytes, reason] of cases) {
    const r = refusal(bytes);
    assert.equal(r ? r.reason : null, reason);
    assert.equal(refusedByLxmf(bytes), reason !== null);
  }
  assert.throws(() => refuseAsPython(cases[0][0], 'a test payload'), (e) => isRefusal(e) && e.reason === 'repeated_key');
  assert.equal(refuseAsPython(cases[2][0], 'a test payload'), undefined);
});

test('fields keyed as the phones key them: any integer width is the number, a float key is no field', () => {
  const bytes = payload(concat(h('84'), h('cf0000000000000005'), h('a178'), h('cb4018000000000000'), h('a179'), h('a17a'), h('01'), h('0c'), h('c40102')));
  const decoded = msgpack.decode(bytes)[3];
  const fields = phoneKeyedFields(bytes, decoded);
  assert.deepEqual([...fields.keys()], [5, 'z', 12]);
  assert.equal(fields.get(5), 'x');
  assert.equal(fields.get('z'), 1);
  assert.deepEqual([...fields.get(12)], [2]);
  assert.equal(fields.has(6), false, 'float 6.0 is no field');
});
