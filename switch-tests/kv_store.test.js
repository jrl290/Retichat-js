// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// lib/kv_store.js, the session's storage (LXMF_BEHAVIOUR.md §11.1): the
// writer keeps localStorage's interface and writes to its backend in order;
// a copy follows the writer and sends its own writes to it; the move from
// localStorage copies once and never changes localStorage. The IndexedDB
// backend itself is exercised in the browser (the page tests).

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { KvStore, MOVED_KEY, moveFromLocalStorage } from '../lib/kv_store.js';

// A backend in memory that records each batch written.
function memoryBackend(entries = []) {
  const held = new Map(entries);
  const batches = [];
  return {
    held,
    batches,
    async loadAll() {
      return [...held];
    },
    async write(batch) {
      batches.push(batch);
      for (const [key, value] of batch) {
        if (value === null) held.delete(key);
        else held.set(key, value);
      }
    },
  };
}

// localStorage's interface over a Map, for the move.
function pageStorage(entries = {}) {
  const map = new Map(Object.entries(entries));
  const writes = [];
  return {
    writes,
    get length() { return map.size; },
    key: (i) => [...map.keys()][i] ?? null,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => { writes.push(['set', k]); map.set(k, String(v)); },
    removeItem: (k) => { writes.push(['remove', k]); map.delete(k); },
    snapshot: () => Object.fromEntries(map),
  };
}

test("the writer: localStorage's interface, kept in memory, written to its backend in order, a tick's writes in one batch", async () => {
  const backend = memoryBackend([['retichat_a', '"1"']]);
  const kv = await new KvStore({ backend }).load();
  assert.equal(kv.getItem('retichat_a'), '"1"');
  assert.equal(kv.getItem('missing'), null);
  const heard = [];
  kv.onChange((changes) => heard.push(changes));
  kv.setItem('retichat_b', 2);
  kv.setItem('retichat_a', 'x');
  kv.removeItem('retichat_b');
  kv.removeItem('never there');
  assert.equal(kv.getItem('retichat_b'), null, 'reads are synchronous');
  assert.equal(kv.getItem('retichat_a'), 'x');
  assert.deepEqual(kv.keys(), ['retichat_a']);
  assert.equal(kv.length, 1);
  assert.equal(kv.key(0), 'retichat_a');
  assert.deepEqual(heard, [[['retichat_b', '2']], [['retichat_a', 'x']], [['retichat_b', null]]], 'each write heard, in order; a removal of nothing is none');
  await kv.flushed();
  assert.equal(backend.batches.length, 1, 'one batch for the tick');
  assert.deepEqual(backend.batches[0], [['retichat_b', null], ['retichat_a', 'x']]);
  assert.deepEqual([...backend.held], [['retichat_a', 'x']]);
  // Later writes, a later batch, after the first.
  kv.setItem('retichat_c', 'y');
  await kv.flushed();
  assert.deepEqual(backend.batches.map((b) => b.map(([k]) => k)), [['retichat_b', 'retichat_a'], ['retichat_c']]);
});

test('a refused write is said, and later writes still go', async () => {
  const lines = [];
  let refuse = true;
  const backend = {
    async loadAll() { return []; },
    async write(batch) {
      if (refuse) throw new Error('quota');
      this.batch = batch;
    },
  };
  const kv = new KvStore({ backend, log: (level, line) => lines.push(`${level} ${line}`) });
  kv.setItem('a', '1');
  await kv.flushed();
  assert.match(lines[0], /^error storage refused 1 write\(s\): quota/);
  refuse = false;
  kv.setItem('b', '2');
  await kv.flushed();
  assert.deepEqual(backend.batch, [['b', '2']]);
});

test("a copy: filled from the writer, follows the writer's changes, sends its own writes, but not those a store call makes quietly", () => {
  const sent = [];
  const copy = new KvStore({ writable: false, onLocalWrite: (changes) => sent.push(changes) }).fill([['retichat_a', '1']]);
  const heard = [];
  copy.onChange((changes) => heard.push(changes));
  copy.apply([['retichat_b', '2'], ['retichat_a', null]]);
  assert.equal(copy.getItem('retichat_a'), null);
  assert.equal(copy.getItem('retichat_b'), '2');
  assert.deepEqual(sent, [], "the writer's own changes are not sent back");
  copy.setItem('retichat_theme', 'light');
  assert.deepEqual(sent, [[['retichat_theme', 'light']]]);
  copy.quietly(() => copy.setItem('retichat_b', '3'));
  assert.equal(copy.getItem('retichat_b'), '3', 'applied here at once');
  assert.equal(sent.length, 1, 'not sent: the writer runs the same call');
  assert.equal(heard.length, 3);
  assert.deepEqual(copy.entries(), [['retichat_b', '3'], ['retichat_theme', 'light']]);
});

test('the move: every retichat_ key copied once, localStorage never changed, nothing written over', async () => {
  const page = pageStorage({
    retichat_identity_private_key: '"ab"',
    retichat_msg_x: '[1]',
    retichat_distro_identity: 'cd',
    other_site_key: 'not ours',
  });
  const before = page.snapshot();
  const backend = memoryBackend([['retichat_msg_x', '[2]']]); // already there: kept
  const copied = await moveFromLocalStorage(backend, page, { now: () => '2026-11-30T12:00:00.000Z' });
  assert.equal(copied, 2);
  assert.equal(backend.held.get('retichat_identity_private_key'), '"ab"');
  assert.equal(backend.held.get('retichat_distro_identity'), 'cd');
  assert.equal(backend.held.get('retichat_msg_x'), '[2]', 'a key already held is not written over');
  assert.equal(backend.held.has('other_site_key'), false);
  assert.equal(backend.held.get(MOVED_KEY), '2026-11-30T12:00:00.000Z');
  assert.deepEqual(page.writes, [], 'localStorage is never written');
  assert.deepEqual(page.snapshot(), before);
  // Once: what localStorage gets afterwards is not copied again.
  page.setItem('retichat_msg_y', '[3]');
  assert.equal(await moveFromLocalStorage(backend, page), null);
  assert.equal(backend.held.has('retichat_msg_y'), false);
});

test('a copy: quiet from quiet() until its release (once, however often called); clear() sends every key as a removal; writes counts each write, quiet or not', () => {
  const sent = [];
  const copy = new KvStore({ writable: false, onLocalWrite: (changes) => sent.push(changes) }).fill([['retichat_a', '1'], ['retichat_b', '2']]);
  assert.equal(copy.writes, 0);
  const release = copy.quiet();
  copy.setItem('retichat_c', '3');
  assert.deepEqual(sent, [], 'not sent while quiet');
  release();
  release(); // a second release changes nothing
  copy.setItem('retichat_d', '4');
  assert.deepEqual(sent, [[['retichat_d', '4']]], 'sent once released');
  copy.quietly(() => copy.quietly(() => copy.setItem('retichat_e', '5')));
  copy.setItem('retichat_f', '6');
  assert.deepEqual(sent.at(-1), [['retichat_f', '6']], 'quiet nests, and ends with the outermost');
  assert.equal(copy.writes, 4, 'every write counted, quiet or not');
  sent.length = 0;
  copy.clear();
  assert.equal(copy.length, 0);
  assert.deepEqual(sent, [[['retichat_a', null], ['retichat_b', null], ['retichat_c', null], ['retichat_d', null], ['retichat_e', null], ['retichat_f', null]]]);
  copy.clear();
  assert.equal(sent.length, 1, 'nothing to clear, nothing sent');
});
