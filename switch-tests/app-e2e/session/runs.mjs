// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The real-app runs for the shared session (LXMF_BEHAVIOUR.md §11.1), in
// headless Chromium against the local rig: two tabs on one session; closing
// one tab in the middle of a send; reloading the only tab; a tab of a newer
// version opening.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { browser, tab, wait, until, createIdentity, command, events, serve, workerEval } from './lib.mjs';

const [url, rfedNode, only = 'all'] = process.argv.slice(2);
const base = url;
const info = await (await fetch(new URL('/e2e/info', base))).json();
const peer = info.peer.destination;
const SP = process.env.SESSION_RUNS_DIR || path.join(os.tmpdir(), 'retichat-session-runs');
mkdirSync(SP, { recursive: true });
const DONE = 'proved'; // the app's word for a message whose proof came back
const say = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
let fails = 0;
const check = (ok, what) => {
  say(ok ? 'PASS' : 'FAIL', what);
  if (!ok) fails++;
};

const statusOf = (t) => t.page.evaluate(() => window.RetichatTest?.client?.status ?? null);
const mine = (t, text) => t.page.evaluate(([p, text]) => (window.RetichatTest?.client ? (window.RetichatTest.messages(p) || []).filter((m) => m.content === text).map((m) => ({ dir: m.dir, status: m.status, id: m.id })) : []), [peer, text]);
async function peerGot(text, from = 0) {
  const ev = await events(base);
  return ev.slice(from).some((e) => e.event === 'message' && e.content?.startsWith(hex(text)));
}
const eventCount = async () => (await events(base)).length;
const opened = [];
const stampingIn = (t) => t.page.evaluate(() => window.RetichatTest.client._stampingNow?.size ?? 0);
// A stamp's time is random (about 2^cost tries, any of which may be the one):
// one is sometimes done in under a second. A send that must be caught in the
// middle of its stamp is sent again, as a new message, when its stamp was
// done before it could be caught (at most four times).
async function sendCaughtStamping(sender, watcher, label) {
  for (let attempt = 1; attempt <= 4; attempt++) {
    const text = `${label} (${attempt})`;
    const from = await eventCount();
    say(`${sender.name} sends (a stamp of ${COST}): ${text}:`, await sender.page.evaluate(([p, t]) => window.RetichatTest.send(p, t), [peer, text]));
    await until(async () => (await stampingIn(watcher)) > 0 || (await peerGot(text, from)), { timeout: 20000, what: `the stamp for "${text}"` });
    if ((await stampingIn(watcher)) > 0 && !(await peerGot(text, from))) return { text, from };
    say(`its stamp was done before it could be caught: sent again`);
    await until(async () => (await mine(watcher, text))[0]?.status === DONE, { timeout: 60000, what: `"${text}" delivered` });
  }
  throw new Error(`no send of "${label}" was caught in the middle of its stamp`);
}
const workerLines = (t) => t.logs.filter((l) => l.includes('[worker]') || l.includes('[session]'));

await serve(base, null); // this checkout
const COST = Number(process.env.COST || 24); // about 9 s on this Mac (the device's own estimate)
{
  const mark = await eventCount();
  await command(base, { cmd: 'stamp_cost', cost: COST });
  await until(async () => (await events(base)).slice(mark).some((e) => e.event === 'stamp_cost' && e.cost === COST), { timeout: 15000, what: "the peer's cost" });
  // Announced again, so the transport node's copy of its announce carries the cost too.
  const again = await eventCount();
  await command(base, { cmd: 'announce' });
  await until(async () => (await events(base)).slice(again).some((e) => e.event === 'announced'), { timeout: 15000, what: "the peer's announce" });
}
const { b, context } = await browser({ rfedNode });
try {
  // ---- Two tabs on one session -------------------------------------------
  const A = await tab(context, url, 'A');
  opened.push(A);
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen in A' });
  await createIdentity(A);
  await until(async () => (await statusOf(A)) === 'online', { timeout: 90000, what: 'A online' });
  const me = await A.page.evaluate(() => window.RetichatTest.identity());
  say('A online as', me.lxmfDest);
  // Above the max stamp setting (20) the user is asked first (§8.4): the setting raised, as in Settings.
  say('max stamp setting now', await A.page.evaluate(() => window.RetichatTest.client.setMaxStampCost(30)));
  check(A.logs.some((l) => l.includes('This tab is a window onto the session')), 'A is a window onto the shared worker');
  check(A.logs.some((l) => l.includes(`HTTP exchange → ${info.nodeUrl}`)), "the session in the worker reads the site's config.json: the rig's node");

  const B = await tab(context, url, 'B');
  opened.push(B);
  await until(async () => (await statusOf(B)) === 'online', { timeout: 30000, what: 'B online' });
  const meB = await B.page.evaluate(() => window.RetichatTest.identity());
  check(meB.lxmfDest === me.lxmfDest, 'B shows the same identity, online at once');
  check(B.logs.some((l) => l.includes('This tab is a window onto the session')), 'B joined the same worker');
  check(!B.logs.some((l) => l.includes('The session runs in the site')), 'no second session started for B');
  check(!(await B.page.evaluate(() => document.body.innerText.includes('Create New Identity'))), 'B shows the app, not the welcome screen');

  // The peer, added in B; its key arrives with its announce.
  await B.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await command(base, { cmd: 'announce' });
  const keyed = (t) => t.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer);
  await until(() => keyed(A), { timeout: 30000, what: "the peer's key, seen in A" });
  check(await keyed(B), "the contact added in B, with its key, is in both tabs");

  // A sends; the peer gets it; both tabs see it delivered.
  let from = await eventCount();
  const t1 = 'two tabs: from tab A';
  say('A sends:', await A.page.evaluate(([p, t]) => window.RetichatTest.send(p, t), [peer, t1]));
  await until(() => peerGot(t1, from), { timeout: 60000, what: 'the peer to get it' });
  check(true, 'the peer got the message sent from A');
  await until(async () => (await mine(B, t1))[0]?.status === DONE, { timeout: 60000, what: 'delivered in B' });
  check((await mine(A, t1))[0]?.status === DONE, 'delivered, in both tabs');

  // The peer sends; both tabs get it.
  const t2 = 'two tabs: from the stock peer';
  await command(base, { cmd: 'send', to: me.lxmfDest, text: t2, method: 'direct', tag: 'two' });
  await until(async () => (await mine(A, t2)).length > 0, { timeout: 90000, what: "the peer's message in A" });
  await until(async () => (await mine(B, t2)).length > 0, { timeout: 10000, what: "the peer's message in B" });
  check(true, "the peer's message is in both tabs");

  if (only === 'two') throw 'done';

  // ---- Closing one tab in the middle of a send ---------------------------
  const estimate = await A.page.evaluate(async (c) => window.RetichatTest.client.stampEstimate(c), COST);
  say(`a stamp of ${COST}: about ${Math.round(estimate * 10) / 10} s here`);
  from = await eventCount();
  // B has the conversation open: what it draws is checked as well.
  await B.page.evaluate((p) => window.RetichatTest.app.openChat(p), peer);
  const markIn = (t, text) => t.page.evaluate((text) => {
    const row = [...document.querySelectorAll('.msg-row[data-msg-id]')].reverse().find((el) => el.textContent.includes(text));
    return row?.querySelector('.msg-status')?.getAttribute('data-msg-status') ?? null;
  }, text);
  let t3;
  ({ text: t3, from } = await sendCaughtStamping(A, B, 'closed mid-send: from tab A'));
  check(true, 'B shows the stamp A started being made (the peer does not have it yet)');
  await until(async () => (await markIn(B, t3)) === 'stamping', { timeout: 5000, what: "the stamping mark in B's open chat" }).catch(() => null);
  check((await markIn(B, t3)) === 'stamping', "B's open chat draws the stamping mark on it");
  await A.page.close();
  say('A closed');
  await until(() => peerGot(t3, from), { timeout: 180000, what: 'the peer to get the message A started' });
  check(true, 'the send A started went on after A closed: the peer got it');
  await until(async () => (await mine(B, t3))[0]?.status === DONE, { timeout: 60000, what: 'delivered in B' });
  check(true, 'B shows it delivered');
  await until(async () => (await markIn(B, t3)) === DONE, { timeout: 5000, what: "the delivered mark in B's open chat" }).catch(() => null);
  check((await markIn(B, t3)) === DONE, `B's open chat draws it delivered (${await markIn(B, t3)})`);

  if (only === 'close') throw 'done';

  // ---- Reloading the only tab --------------------------------------------
  let t4;
  ({ text: t4, from } = await sendCaughtStamping(B, B, 'reloaded mid-send: from tab B'));
  check(true, 'the stamp is being made when B reloads');
  const before = B.logs.length;
  await B.page.reload();
  say('B reloaded');
  await until(async () => (await statusOf(B)) === 'online', { timeout: 60000, what: 'B online again' });
  const after = B.logs.slice(before);
  const newWorker = after.some((l) => l.includes('The session runs in the site'));
  say(newWorker ? 'the worker started again (it did not outlive the reload)' : 'the same worker went on across the reload');
  await until(() => peerGot(t4, from), { timeout: 180000, what: 'the peer to get the message sent before the reload' });
  check(true, 'the send made before the reload reached the peer');
  await until(async () => (await mine(B, t4))[0]?.status === DONE, { timeout: 60000, what: 'delivered in B after the reload' });
  check((await mine(B, t4)).length === 1, 'delivered, once, after the reload');
  await command(base, { cmd: 'stamp_cost', cost: 0 });

  if (only === 'reload') throw 'done';

  // ---- A tab of a newer version opening ----------------------------------
  const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const newer = path.join(SP, 'newer-client');
  rmSync(newer, { recursive: true, force: true });
  mkdirSync(newer, { recursive: true });
  for (const f of ['index.html', 'app.js', 'style.css', 'retichat-icon.png']) cpSync(path.join(repo, f), path.join(newer, f));
  cpSync(path.join(repo, 'lib'), path.join(newer, 'lib'), { recursive: true });
  const vf = path.join(newer, 'lib', 'session_version.js');
  writeFileSync(vf, readFileSync(vf, 'utf8').replace(/SESSION_VERSION = '[^']*'/, "SESSION_VERSION = 'newer-1'"));
  await serve(base, newer);
  const bBefore = B.logs.length;
  const C = await tab(context, url, 'C');
  opened.push(C);
  await until(async () => (await statusOf(C)) === 'online', { timeout: 90000, what: 'C (newer) online' });
  check(C.logs.some((l) => l.includes('newer-1')), 'C runs the newer version');
  await until(async () => (await statusOf(B)) === 'online' && B.logs.slice(bBefore).some((l) => l.includes('newer-1')), { timeout: 60000, what: 'B reloaded onto the newer version' });
  check(true, "B (the older version's tab) reloaded, and is a window onto the newer session");
  const running = await workerEval(b, 'RetichatSession.worker.host.tabs.size');
  say('shared workers now:', JSON.stringify(running));
  check(Array.isArray(running) && running.length === 1 && running[0].worker.includes('newer-1'), 'one session runs: the older version stopped');
  const meC = await C.page.evaluate(() => window.RetichatTest.identity());
  check(meC.lxmfDest === me.lxmfDest, 'the newer session has the same identity');
  check((await mine(C, t1))[0]?.status === DONE, "the newer session has the older one's messages");
  const t5 = 'newer version: from the stock peer';
  await command(base, { cmd: 'send', to: me.lxmfDest, text: t5, method: 'direct', tag: 'newer' });
  await until(async () => (await mine(C, t5)).length > 0 && (await mine(B, t5)).length > 0, { timeout: 90000, what: "the peer's message in both newer tabs" });
  check(true, "a message from the peer reaches both tabs of the newer version");
  say('B log since the switch:\n  ' + workerLines(B).slice(-12).join('\n  '));
} catch (e) {
  if (e !== 'done') {
    fails++;
    say('FAIL', e?.message ?? e);
  }
} finally {
  if (fails || process.env.SHOW_LOGS) {
    for (const t of opened) {
      try {
        if (!t.page.isClosed()) say(t.name, 'messages:', JSON.stringify(await t.page.evaluate((p) => (window.RetichatTest.messages(p) || []).map((m) => [m.dir, m.content?.slice(0, 30), m.status]), peer)));
      } catch {}
      say('--- tab', t.name, 'last lines:\n  ' + t.logs.filter((l) => !/messages for|^log   \[|^table /.test(l)).slice(-Number(process.env.SHOW_LOGS || 45)).join('\n  '));
    }
  }
  await serve(base, null);
  await b.close();
  say(fails ? `${fails} failure(s)` : 'all passed');
}
