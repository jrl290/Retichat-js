// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// LXMF_BEHAVIOUR.md §11.1, "Unconfirmed" (James, 2026-11-30), in the real
// client on the local rig (switch-tests/app-e2e/run.js). The browser closes
// while a send has gone out with no answer: the rig's stock peer, or its
// RFed node, is paused (SIGSTOP) so that nothing answers. At the next open
// the send is unconfirmed: it says so, it is not sent again by itself, and
// the user's Send again sends it, as the same message or post.
//
//   node switch-tests/app-e2e/session/unconfirmed.mjs <client url> <rfed identity>
import { execFileSync } from 'node:child_process';
import { rmSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { persistentBrowser, tab, until, createIdentity, events, wait, peerAsks } from './lib.mjs';

const [url, rfedNode] = process.argv.slice(2);
const base = url;
const info = await (await fetch(new URL('/e2e/info', base))).json();
const peer = info.peer.destination;
const SP = process.env.SESSION_RUNS_DIR || path.join(os.tmpdir(), 'retichat-session-runs');
mkdirSync(SP, { recursive: true });
const dir = path.join(SP, 'unconfirmed-profile');
rmSync(dir, { recursive: true, force: true });
const say = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
let fails = 0;
const check = (ok, what) => { say(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
const statusOf = (t) => t.page.evaluate(() => window.RetichatTest?.client?.status ?? null);
const mine = (t, text) => t.page.evaluate(([p, text]) => (window.RetichatTest.messages(p) || []).filter((m) => m.content === text)
  .map((m) => ({ status: m.status, id: m.id, hash: m.lxmfHash ?? null, wentOut: m.wentOut === true })), [peer, text]);
const posts = (t, channel, text) => t.page.evaluate(([c, text]) => window.RetichatTest.channelMessages(c).filter((m) => m.content === text), [channel, text]);
const peerGot = async (text, from) => (await events(base)).slice(from).filter((e) => e.event === 'message' && e.content?.startsWith(hex(text)));

// The one process whose command line matches, which this run pauses and
// always lets go again.
const pidOf = (pattern) => {
  const pids = execFileSync('pgrep', ['-f', pattern], { encoding: 'utf8' }).trim().split('\n').filter(Boolean).map(Number);
  if (pids.length !== 1) throw new Error(`${pids.length} processes match ${pattern}`);
  return pids[0];
};
const paused = new Set();
const pause = (pid, what) => { process.kill(pid, 'SIGSTOP'); paused.add(pid); say(`${what} paused`); };
const resume = (pid, what) => { process.kill(pid, 'SIGCONT'); paused.delete(pid); say(`${what} resumed`); };
// Whatever ends this run, nothing it paused stays paused.
process.on('exit', () => { for (const pid of paused) { try { process.kill(pid, 'SIGCONT'); } catch {} } });
process.on('unhandledRejection', (e) => { fails++; say('FAIL', e?.message ?? e); });

const tabs = [];
let context = null;
const reopen = async (name) => {
  ({ context } = await persistentBrowser({ dir, rfedNode }));
  const t = await tab(context, url, name);
  tabs.push(t);
  await until(async () => (await statusOf(t)) === 'online', { timeout: 90000, what: `${name} online` });
  return t;
};
try {
  // No stamp, so the message goes at once.
  await peerAsks(base, 0);
  ({ context } = await persistentBrowser({ dir, rfedNode }));
  let A = await tab(context, url, 'A');
  tabs.push(A);
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(A);
  await until(async () => (await statusOf(A)) === 'online', { timeout: 90000, what: 'online' });
  // The rig's PHP node may answer for the peer with an earlier announce that
  // asks a stamp (switch-tests/SESSION_NOTES.md): made, not asked about.
  await A.page.evaluate(() => window.RetichatTest.client.setMaxStampCost(30));
  await A.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => A.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000, what: "the peer's key" });
  const channel = `unconfirmed-${Date.now().toString(36)}`;
  await A.page.evaluate((c) => window.RetichatTest.joinChannel(c), channel);

  // ---- A direct message ----
  const peerPid = pidOf('lxmf-tests/e2e/peer.py');
  const from = (await events(base)).length;
  const text = 'unconfirmed: sent while the peer could not answer';
  pause(peerPid, 'the stock peer');
  say('sends:', await A.page.evaluate(([p, t]) => window.RetichatTest.send(p, t), [peer, text]));
  await until(async () => (await mine(A, text))[0]?.wentOut, { timeout: 60000, what: 'the message to go out (after its stamp, if one is asked)' });
  // A moment for the session's storage to take it (lib/kv_store.js writes a
  // little behind); well inside the 5 s before a propagated copy would go.
  await wait(1500);
  const before = (await mine(A, text))[0];
  check(before?.status === 'sending' && before.wentOut, `it had gone out and was waiting for its proof (${JSON.stringify(before)})`);
  await context.close();
  say('the browser closed (the shared worker with it)');

  A = await reopen('A again');
  await until(async () => (await mine(A, text))[0]?.status === 'unconfirmed', { timeout: 30000, what: 'it unconfirmed' });
  check(true, 'at the next open it is unconfirmed');
  check(A.logs.some((l) => l.includes('had gone out when the session that sent it stopped, with no answer: unconfirmed, and not sent again')), 'the session says why');
  await A.page.evaluate((p) => window.RetichatTest.app.openChat(p), peer);
  const row = A.page.locator('.msg-row', { hasText: text });
  await until(() => row.locator('.msg-unconfirmed').count(), { what: 'the bubble to say so' });
  check((await row.locator('.msg-unconfirmed').innerText()).includes('Not confirmed: the session stopped before its delivery was confirmed.'), 'its bubble says that the session stopped before its delivery was confirmed');
  check((await row.locator('.msg-status').getAttribute('data-msg-status')) === 'unconfirmed', 'its mark is the unconfirmed one');
  // Not sent again by itself: had it gone again, with the peer paused, its
  // propagated copy would have gone after 5 s.
  await wait(10000);
  check((await mine(A, text))[0]?.status === 'unconfirmed', 'ten seconds on, it is still unconfirmed: nothing sent it again');
  resume(peerPid, 'the stock peer');
  await wait(5000);
  const firstCopies = await peerGot(text, from);
  say(`the peer got ${firstCopies.length} cop${firstCopies.length === 1 ? 'y' : 'ies'} of the first send once it was resumed`);
  check((await mine(A, text))[0]?.status === 'unconfirmed', "the peer's late proof answers no packet of this session: still unconfirmed");

  await row.locator('.msg-send-again').click();
  say('Send again clicked');
  await until(async () => (await mine(A, text))[0]?.status === 'proved', { timeout: 60000, what: 'it delivered' });
  check(true, 'sent again, it is delivered');
  const after = (await mine(A, text))[0];
  check(after.hash === before.hash, `the same message, the same hash (${before.hash?.slice(0, 12)})`);
  const copies = await peerGot(text, from);
  check(copies.length === 1 && copies[0].hash === before.hash, `the peer keeps it once (${copies.length})`);
  check(await row.locator('.msg-unconfirmed').count() === 0, 'its bubble no longer says it is unconfirmed');

  // ---- A channel post ----
  const rfedPid = pidOf('[-]m rfed --config');
  const postText = 'unconfirmed: posted while the RFed node could not answer';
  pause(rfedPid, 'the RFed node');
  // Not waited for: it settles only once the node answers, and its page
  // closes before that.
  A.page.evaluate(([c, t]) => window.RetichatTest.postChannel(c, t).catch(() => null), [channel, postText]).catch(() => {});
  await until(async () => (await posts(A, channel, postText))[0]?.wentOut, { timeout: 60000, what: 'the post to go out' });
  await wait(1500);
  check((await posts(A, channel, postText))[0]?.status === 'sending', 'the post had gone out and was waiting for its answer');
  await context.close();
  say('the browser closed');

  A = await reopen('A, a third time');
  await until(async () => (await posts(A, channel, postText))[0]?.status === 'unconfirmed', { timeout: 30000, what: 'the post unconfirmed' });
  check(true, 'at the next open the post is unconfirmed');
  await A.page.evaluate((c) => window.RetichatTest.app.openChat(c), channel);
  const postRow = A.page.locator('.msg-row', { hasText: postText });
  await until(() => postRow.locator('.msg-unconfirmed').count(), { what: 'the post to say so' });
  check((await postRow.locator('.msg-unconfirmed').innerText()).includes('the session stopped before the node confirmed it'), 'its bubble says the node has not confirmed it');
  await postRow.locator('.msg-send-again').click();
  say('Send again clicked (the RFed node still paused)');
  await until(async () => (await posts(A, channel, postText))[0]?.status === 'sending', { timeout: 10000, what: 'the post sending again' });
  resume(rfedPid, 'the RFed node');
  await until(async () => (await posts(A, channel, postText))[0]?.status === 'sent', { timeout: 90000, what: 'the post sent' });
  check(true, 'sent again, the node has it: sent');
  check((await posts(A, channel, postText)).length === 1, 'shown once');
  await context.close();
} catch (e) {
  fails++;
  say('FAIL', e?.message ?? e);
} finally {
  for (const pid of paused) { try { process.kill(pid, 'SIGCONT'); } catch {} }
  if (fails) for (const t of tabs) say('--- tab', t.name, ':\n  ' + t.logs.filter((l) => !/messages for|^log   \[|^table /.test(l)).slice(-50).join('\n  '));
  await context?.close().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
  say(fails ? `${fails} failure(s)` : 'all passed');
}
