// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The session restarting from storage (LXMF_BEHAVIOUR.md §11.1): the browser
// closes in the middle of a stamp, so the shared worker ends; the next open
// starts the session again from storage, and the message's stamp starts
// again, and it is sent.
import { rmSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { persistentBrowser, tab, until, createIdentity, command, events, wait, peerAsks } from './lib.mjs';

const [url, rfedNode, costArg = '24'] = process.argv.slice(2);
const base = url;
const COST = Number(costArg);
const info = await (await fetch(new URL('/e2e/info', base))).json();
const peer = info.peer.destination;
const SP = process.env.SESSION_RUNS_DIR || path.join(os.tmpdir(), 'retichat-session-runs');
mkdirSync(SP, { recursive: true });
const dir = path.join(SP, 'restart-profile');
rmSync(dir, { recursive: true, force: true });
const say = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
let fails = 0;
const check = (ok, what) => { say(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
const statusOf = (t) => t.page.evaluate(() => window.RetichatTest?.client?.status ?? null);
const mine = (t, text) => t.page.evaluate(([p, text]) => (window.RetichatTest.messages(p) || []).filter((m) => m.content === text).map((m) => ({ status: m.status, id: m.id, hash: m.lxmfHash ?? null })), [peer, text]);
const peerGot = async (text, from) => (await events(base)).slice(from).some((e) => e.event === 'message' && e.content?.startsWith(hex(text)));
const tabs = [];
let context = null;
try {
  await peerAsks(base, COST);
  ({ context } = await persistentBrowser({ dir, rfedNode }));
  let A = await tab(context, url, 'A');
  tabs.push(A);
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(A);
  await until(async () => (await statusOf(A)) === 'online', { timeout: 90000, what: 'online' });
  const me = await A.page.evaluate(() => window.RetichatTest.identity());
  await A.page.evaluate(() => window.RetichatTest.client.setMaxStampCost(30));
  await A.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => A.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000, what: "the peer's key" });
  // A stamp's time is random: one done before the browser could close is
  // sent again, as a new message (at most four times).
  const stampingNow = () => A.page.evaluate(() => window.RetichatTest.client._stampingNow?.size ?? 0);
  let from;
  let text;
  for (let attempt = 1; ; attempt++) {
    from = (await events(base)).length;
    text = `restarted: the browser closed while its stamp was made (${attempt})`;
    say('sends:', await A.page.evaluate(([p, t]) => window.RetichatTest.send(p, t), [peer, text]));
    await until(async () => (await stampingNow()) > 0 || (await peerGot(text, from)), { timeout: 20000, what: 'the stamp to start' });
    // A moment for the session's storage to take the message's state: its
    // writes reach IndexedDB a little behind (lib/kv_store.js), and a browser
    // killed within milliseconds of a change can lose it.
    await wait(1500);
    if ((await stampingNow()) > 0 && !(await peerGot(text, from))) break;
    if (attempt === 4) throw new Error('no send was caught in the middle of its stamp');
    say('its stamp was done before the browser could close: sent again');
    await until(async () => (await mine(A, text))[0]?.status === 'proved', { timeout: 60000, what: `"${text}" delivered` });
  }
  check(true, 'its stamp is being made when the browser closes');
  const before = await mine(A, text);
  say('before the close:', JSON.stringify(before));
  await context.close();
  say('the browser closed (the shared worker with it)');
  await wait(2000);
  check(!(await peerGot(text, from)), 'nothing reached the peer while the browser was closed');

  ({ context } = await persistentBrowser({ dir, rfedNode }));
  A = await tab(context, url, 'A again');
  tabs.push(A);
  await until(async () => (await statusOf(A)) === 'online', { timeout: 90000, what: 'online again' });
  check((await A.page.evaluate(() => window.RetichatTest.identity().lxmfDest)) === me.lxmfDest, 'the same identity, from storage');
  check(A.logs.some((l) => l.includes('The session runs in the site')), 'a new shared worker started the session again');
  await until(() => peerGot(text, from), { timeout: 120000, what: 'the peer to get the message' });
  check(true, 'the message whose stamp was cut off was stamped again and sent');
  // The same message as before the browser closed (its hash), so the
  // Distro's sent copy owed then names what the peer got.
  const got = (await events(base)).slice(from).find((e) => e.event === 'message' && e.content?.startsWith(hex(text)));
  check(Boolean(before[0]?.hash) && got?.hash === before[0].hash, `the same message as first handed on (${before[0]?.hash?.slice(0, 12)}, got ${got?.hash?.slice(0, 12)})`);
  await until(async () => (await mine(A, text))[0]?.status === 'proved', { timeout: 60000, what: 'it delivered' });
  check((await mine(A, text)).length === 1, 'shown delivered, once');
  await context.close();
} catch (e) {
  fails++;
  say('FAIL', e?.message ?? e);
} finally {
  if (fails) for (const t of tabs) say('--- tab', t.name, ':\n  ' + t.logs.filter((l) => !/messages for|^log   \[|^table /.test(l)).slice(-40).join('\n  '));
  // Its browser closed whatever happened, or this run would not end.
  await context?.close().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
  say(fails ? `${fails} failure(s)` : 'all passed');
}
