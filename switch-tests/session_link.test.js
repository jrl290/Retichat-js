// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// lib/session_link.js, the session and its tabs over one port each
// (LXMF_BEHAVIOUR.md §11.1): a tab of the session's version gets the storage
// and the state; storage changes, state and events reach every tab in the
// order they happened; a call is answered after the storage it wrote; a
// store method a tab made runs again in the session; a tab of another
// version is told to reload; a tab's going is counted.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { KvStore } from '../lib/kv_store.js';
import { SessionHost, SessionView } from '../lib/session_link.js';

// A round trip: replies come in order, so once it is answered, everything
// sent before it both ways has been taken.
const flush = (t) => t.view.call('ping');

function session({ version = 'v1', calls = {}, runs = [] } = {}) {
  const storage = new KvStore().fill([['retichat_a', '1']]);
  const state = { status: 'online', count: 0 };
  const tabsSeen = [];
  const pages = [];
  const host = new SessionHost({
    version,
    storage,
    state: () => ({ ...state }),
    call: (path, args) => (path === 'ping' ? 'pong' : calls[path](...args)),
    run: (path, args) => runs.push([path, args]),
    onPage: (event) => pages.push(event),
    onTabs: (n) => tabsSeen.push(n),
  });
  return { host, storage, state, tabsSeen, pages, runs };
}

async function tab(host, version = 'v1') {
  const { port1, port2 } = new MessageChannel();
  host.connect(port1);
  const view = new SessionView({ port: port2, version });
  const seen = [];
  for (const kind of ['kv', 'state', 'event', 'ui', 'reload', 'stopped']) view.on(kind, (v) => seen.push([kind, v]));
  const started = await view.start();
  return { view, started, seen, close: () => { port1.close(); port2.close(); } };
}

test("a tab of the session's version gets the storage and the state; changes, state and events follow in order", async () => {
  const s = session({ calls: { 'RnsClient.send': (text) => { s.storage.setItem('retichat_sent', text); return { id: 'm1', text }; } } });
  const a = await tab(s.host);
  assert.deepEqual(a.started.kv, [['retichat_a', '1']]);
  assert.deepEqual(a.started.state, { status: 'online', count: 0 });
  assert.deepEqual(s.tabsSeen, [1]);
  // The session writes, then tells an event: the tab gets the change, the state, then the event.
  s.storage.setItem('retichat_b', '2');
  s.state.count = 1;
  s.host.event('message', [null, 'peer']);
  await flush(a);
  assert.deepEqual(a.seen, [
    ['kv', [['retichat_b', '2']]],
    ['state', { status: 'online', count: 1 }],
    ['event', { name: 'message', args: [null, 'peer'] }],
  ]);
  // A call: answered after the storage it wrote.
  a.seen.length = 0;
  const reply = await a.view.call('RnsClient.send', ['hello']);
  assert.deepEqual(reply, { id: 'm1', text: 'hello' });
  assert.deepEqual(a.seen, [['kv', [['retichat_sent', 'hello']]]], 'the change came before the answer');
  a.close();
});

test("a failed call rejects with the session's error; a store method a tab made runs in the session; the tab's own writes reach the storage", async () => {
  const s = session({ calls: { 'RnsClient.fail': () => { throw Object.assign(new Error('not connected'), { code: 'offline' }); } } });
  const a = await tab(s.host);
  await assert.rejects(a.view.call('RnsClient.fail'), { message: 'not connected', code: 'offline' });
  a.view.run('MsgStore.remove', ['peer', 'm1']);
  a.view.write([['retichat_theme', 'light'], ['retichat_a', null]]);
  a.view.page('visible');
  await flush(a);
  assert.deepEqual(s.runs, [['MsgStore.remove', ['peer', 'm1']]]);
  assert.equal(s.storage.getItem('retichat_theme'), 'light');
  assert.equal(s.storage.getItem('retichat_a'), null);
  assert.deepEqual(s.pages, ['visible']);
  a.close();
});

test('two tabs both follow; a tab of another version is told to reload and gets nothing; a tab going is counted', async () => {
  const s = session();
  const a = await tab(s.host);
  const b = await tab(s.host);
  s.storage.setItem('retichat_c', '3');
  s.host.ui('distroImportPrompt', ['Alice']);
  await flush(a);
  await flush(b);
  for (const t of [a, b]) {
    assert.deepEqual(t.seen.filter(([k]) => k === 'kv'), [['kv', [['retichat_c', '3']]]]);
    assert.deepEqual(t.seen.filter(([k]) => k === 'ui'), [['ui', { name: 'distroImportPrompt', args: ['Alice'] }]]);
  }
  const old = await tab(s.host, 'v0');
  assert.deepEqual(old.started, { reload: { reason: 'version', version: 'v1' } });
  assert.deepEqual(s.tabsSeen, [1, 2], 'the tab of another version is not one of its tabs');
  b.view.bye();
  await flush(a);
  await new Promise((resolve) => setTimeout(resolve, 20)); // b's bye has no answer to wait for
  assert.deepEqual(s.tabsSeen, [1, 2, 1]);
  for (const t of [a, b, old]) t.close();
});

test('the session stopping fails the calls still waiting', async () => {
  const s = session({ calls: { 'RnsClient.slow': () => new Promise(() => {}) } });
  const a = await tab(s.host);
  const waiting = a.view.call('RnsClient.slow');
  await flush(a);
  s.host.send({ stopped: { reason: 'a newer version opened' } });
  await assert.rejects(waiting, { code: 'stopped', message: /a newer version opened/ });
  a.close();
});

test('a message the port cannot carry goes without what it could not carry, and is said: no tab is left waiting for its ready', async () => {
  const storage = new KvStore().fill([['retichat_a', '1']]);
  const lines = [];
  const host = new SessionHost({
    version: 'v1',
    storage,
    state: () => ({ status: 'online', notData: () => 'a method put in the state by mistake' }),
    call: () => 'pong',
    log: (level, line) => lines.push(`${level} ${line}`),
  });
  const { port1, port2 } = new MessageChannel();
  host.connect(port1);
  const view = new SessionView({ port: port2, version: 'v1' });
  const started = await view.start();
  assert.deepEqual(started.state, { status: 'online' });
  assert.deepEqual(started.kv, [['retichat_a', '1']]);
  assert.match(lines[0], /^error a ready message to a tab could not be sent as it was \(DataCloneError/);
  port1.close();
  port2.close();
});

test('a session that could not start in the worker says so: the tab starts it itself, and calls still waiting fail', async () => {
  const { port1, port2 } = new MessageChannel();
  // As session_worker.js answers every tab when app.js could not load.
  port1.onmessage = () => port1.postMessage({ failed: { why: 'app.js: SyntaxError' } });
  const view = new SessionView({ port: port2, version: 'v1' });
  const failed = [];
  view.on('failed', (f) => failed.push(f));
  const started = await view.start();
  assert.deepEqual(started, { failed: { why: 'app.js: SyntaxError' } });
  assert.deepEqual(failed, [{ why: 'app.js: SyntaxError' }]);
  port1.close();
  port2.close();
});
