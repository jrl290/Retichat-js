// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The profile check (LXMF_BEHAVIOUR.md §11.1): a profile made in today's
// client (main, or web-stamps) is upgraded to web-session, with the old tab
// still open; rolled back, with web-session's session still running; and
// taken forward again. At one origin, one browser profile, as a user's.
import { rmSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { persistentBrowser, tab, until, createIdentity, command, events, serve, wait } from './lib.mjs';

const [url, rfedNode, baseDir, baseName] = process.argv.slice(2);
const info = await (await fetch(new URL('/e2e/info', url))).json();
const peer = info.peer.destination;
const SP = process.env.SESSION_RUNS_DIR || path.join(os.tmpdir(), 'retichat-session-runs');
mkdirSync(SP, { recursive: true });
const dir = path.join(SP, `profile-${baseName}`);
rmSync(dir, { recursive: true, force: true });
const say = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let fails = 0;
const check = (ok, what) => { say(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
const statusOf = (t) => t.page.evaluate(() => window.RetichatTest?.client?.status ?? null);
const texts = (t) => t.page.evaluate((p) => (window.RetichatTest.messages(p) || []).map((m) => m.content), peer);
const overlay = (t) => t.page.evaluate(() => document.querySelector('[data-tab-state]')?.getAttribute('data-tab-state') ?? null);
const pageStorage = (t) => t.page.evaluate(() => { const o = {}; for (let i = 0; i < window.localStorage.length; i++) { const k = window.localStorage.key(i); o[k] = window.localStorage.getItem(k); } return o; });
const fromPeer = async (t, text, lxmfDest) => {
  await command(url, { cmd: 'send', to: lxmfDest, text, method: 'direct', tag: text.slice(0, 8) });
  await until(async () => (await texts(t)).includes(text), { timeout: 120000, what: `"${text}" in ${t.name}` });
};
const tabs = [];
let context;
try {
  // ---- Today's client: the profile -----------------------------------------
  await serve(url, baseDir);
  ({ context } = await persistentBrowser({ dir, rfedNode }));
  const T1 = await tab(context, url, `${baseName} tab`);
  tabs.push(T1);
  await until(() => T1.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(T1);
  await until(async () => (await statusOf(T1)) === 'online', { timeout: 90000, what: `${baseName} online` });
  const me = await T1.page.evaluate(() => window.RetichatTest.identity());
  await T1.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => T1.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000, what: "the peer's key" });
  await fromPeer(T1, 'p1: to today\'s client', me.lxmfDest);
  await T1.page.evaluate((p) => window.RetichatTest.send(p, 'o1: from today\'s client'), peer);
  await wait(1500);
  say(`${baseName}: identity ${me.lxmfDest}, messages`, JSON.stringify(await texts(T1)));
  const before = await pageStorage(T1);
  say(`${baseName}: ${Object.keys(before).length} keys in localStorage`);

  // ---- Upgrade, the old tab still open ---------------------------------------
  await serve(url, null);
  const T2 = await tab(context, url, 'web-session tab');
  tabs.push(T2);
  await until(async () => (await overlay(T2)) === 'blocked', { timeout: 30000, what: 'the web-session tab to show the other tab is active' });
  check(true, "web-session's tab says Retichat is open in another tab (today's pop-up), and does not connect");
  check((await T1.page.evaluate(() => window.RetichatTest.tab())) === 'active' && (await statusOf(T1)) === 'online', "today's tab stays active and online");
  await T2.page.getByRole('button', { name: 'Use here' }).click();
  await until(async () => (await statusOf(T2)) === 'online', { timeout: 90000, what: 'web-session online after Use here' });
  await until(async () => (await overlay(T1)) === 'taken-over', { timeout: 10000, what: "today's tab to stop" });
  check(true, "Use here: web-session's session takes over, today's tab stops and says so");
  // From here only web-session runs: today's tab is closed. What today's tab
  // wrote while it was open (a status its own message reached) is its own,
  // and only said.
  await T1.page.close();
  const shown = (v) => { try { return JSON.stringify(JSON.parse(v).map?.((m) => [m.content?.slice(0, 24), m.status, m.dir]) ?? v).slice(0, 300); } catch { return String(v).slice(0, 300); } };
  const diff = (a, b) => [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => a[k] !== b[k]);
  const quiet = await pageStorage(T2);
  for (const k of diff(before, quiet)) say(`  ${k} changed while today's tab was still open:\n    before: ${shown(before[k])}\n    after:  ${shown(quiet[k])}`);
  check((await overlay(T2)) === null, "web-session's tab no longer shows the pop-up");
  check((await T2.page.evaluate(() => window.RetichatTest.identity().lxmfDest)) === me.lxmfDest, 'web-session: the same identity');
  const upgraded = await texts(T2);
  check(upgraded.includes("p1: to today's client") && upgraded.includes("o1: from today's client"), `web-session: the messages made in today's client (${JSON.stringify(upgraded)})`);
  check(T2.logs.some((l) => l.includes('storage moved from localStorage to IndexedDB')), 'the move was made, once');
  await T2.page.evaluate((p) => window.RetichatTest.send(p, 'o2: from web-session'), peer);
  await until(async () => (await texts(T2)).includes('o2: from web-session'), { timeout: 10000, what: 'web-session to store its send' });
  await fromPeer(T2, 'p2: to web-session', me.lxmfDest);
  check(true, 'web-session sends and receives');
  const after = await pageStorage(T2);
  const changed = diff(quiet, after);
  check(changed.length === 0, `localStorage unchanged by web-session while it ran (sending, receiving)${changed.length ? ': ' + changed.join(', ') : ''}`);
  for (const k of changed) say(`  ${k}\n    before: ${shown(quiet[k])}\n    after:  ${shown(after[k])}`);

  // ---- Rollback, web-session's session still running ------------------------
  await serve(url, baseDir);
  const T3 = await tab(context, url, `${baseName} tab again`);
  tabs.push(T3);
  await until(async () => (await overlay(T3)) === 'blocked', { timeout: 30000, what: "today's tab to show the other tab is active" });
  check((await statusOf(T2)) === 'online', "today's client opened: blocked by web-session's session, which goes on");
  await T3.page.getByRole('button', { name: 'Use here' }).click();
  await until(async () => (await statusOf(T3)) === 'online', { timeout: 90000, what: "today's client online after Use here" });
  await until(async () => (await overlay(T2)) === 'taken-over', { timeout: 10000, what: "web-session's tab to show its session stopped" });
  check(true, "Use here in today's client: web-session's session stops, and its tab says so");
  check((await T3.page.evaluate(() => window.RetichatTest.identity().lxmfDest)) === me.lxmfDest, `${baseName} again: the same identity`);
  const rolled = await texts(T3);
  check(rolled.includes("p1: to today's client") && rolled.includes("o1: from today's client"), `${baseName} again: its own messages`);
  say(`${baseName} again: ${rolled.includes('p2: to web-session') ? 'has' : 'does not have'} the message received in web-session (copy-once: expected not)`);
  await fromPeer(T3, `p3: to ${baseName} after the rollback`, me.lxmfDest);
  check(true, `${baseName} again receives`);
  await T2.page.close();
  await T3.page.close();

  // ---- Forward again ---------------------------------------------------------
  await serve(url, null);
  const T4 = await tab(context, url, 'web-session again');
  tabs.push(T4);
  await until(async () => (await statusOf(T4)) === 'online', { timeout: 90000, what: 'web-session online again' });
  const forward = await texts(T4);
  check(forward.includes('p2: to web-session'), 'web-session again: what it had (IndexedDB)');
  check(!T4.logs.some((l) => l.includes('storage moved from localStorage to IndexedDB')), 'no second move');
  say(`web-session again: ${forward.includes(`p3: to ${baseName} after the rollback`) ? 'has' : 'does not have'} the message received after the rollback (copy-once: expected not, until a merge)`);
  await context.close();
} catch (e) {
  fails++;
  say('FAIL', e?.message ?? e);
  for (const t of tabs) say('--- tab', t.name, ':\n  ' + t.logs.filter((l) => !/messages for|^log   \[|^table /.test(l)).slice(-25).join('\n  '));
  await context?.close().catch(() => {});
} finally {
  await serve(url, null);
  rmSync(dir, { recursive: true, force: true });
  say(fails ? `${fails} failure(s)` : 'all passed');
}
