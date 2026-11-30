// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// LXMF_BEHAVIOUR.md §8.5 in a real browser, on the shared session: while a
// message waits for a stamp, its bubble shows the time (the average for its
// cost, and how long the work has run) and Cancel, in every tab; Cancel in
// one tab stops the work, and the message, marked not sent, says that its
// stamp was cancelled, in every tab; nothing reaches the peer. A short
// average's controls show once the work has run 5 seconds. A channel post's
// stamp the same (the rig started with RFED_POST_COST above the setting's
// 5-second mark, 24 here).
import { browser, tab, until, createIdentity, command, events, wait } from './lib.mjs';

const [url, rfedNode, costArg = '24'] = process.argv.slice(2);
const base = url;
const COST = Number(costArg);
const info = await (await fetch(new URL('/e2e/info', base))).json();
const peer = info.peer.destination;
const say = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
let fails = 0;
const check = (ok, what) => { say(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
const eventCount = async () => (await events(base)).length;
const peerGot = async (text, from) => (await events(base)).slice(from).some((e) => e.event === 'message' && e.content?.startsWith(hex(text)));
// What a row shows: its mark, the controls (shown or not), their text, the running time, its note.
const rowOf = (t, text) => t.page.evaluate((text) => {
  const row = [...document.querySelectorAll('.msg-row[data-msg-id]')].reverse().find((el) => el.textContent.includes(text));
  if (!row) return null;
  const controls = row.querySelector('.msg-stamp');
  const ran = row.querySelector('.msg-stamp-ran');
  return {
    mark: row.querySelector('.msg-status')?.getAttribute('data-msg-status') ?? null,
    controls: controls ? getComputedStyle(controls).visibility : null,
    said: row.querySelector('.msg-stamp-time')?.textContent ?? null,
    // The running time as drawn: its counters' animated values (a
    // pseudo-element's computed content is the counter expression, not
    // its text).
    ran: ran ? `${getComputedStyle(ran).getPropertyValue('--stamp-minutes').trim()}:${getComputedStyle(ran).getPropertyValue('--stamp-seconds').trim().padStart(2, '0')} so far` : null,
    cancel: Boolean(row.querySelector('.msg-stamp-cancel')),
    note: row.querySelector('.msg-send-error, .msg-attach-note')?.textContent ?? null,
  };
}, text);
const tabs = [];

// The peer's cost, before any client asks for its path.
{
  const mark = await eventCount();
  await command(base, { cmd: 'stamp_cost', cost: COST });
  await until(async () => (await events(base)).slice(mark).some((e) => e.event === 'stamp_cost' && e.cost === COST), { timeout: 15000, what: "the peer's cost" });
  const again = await eventCount();
  await command(base, { cmd: 'announce' });
  await until(async () => (await events(base)).slice(again).some((e) => e.event === 'announced'), { timeout: 15000, what: "the peer's announce" });
}
const { b, context } = await browser({ rfedNode });
try {
  const A = await tab(context, url, 'A');
  tabs.push(A);
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(A);
  await until(async () => (await A.page.evaluate(() => window.RetichatTest?.client?.status)) === 'online', { timeout: 90000, what: 'A online' });
  await A.page.evaluate(() => window.RetichatTest.client.setMaxStampCost(30));
  await A.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => A.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000, what: "the peer's key" });
  const B = await tab(context, url, 'B');
  tabs.push(B);
  await until(async () => (await B.page.evaluate(() => window.RetichatTest?.client?.status)) === 'online', { timeout: 30000, what: 'B online' });
  for (const t of [A, B]) await t.page.evaluate((p) => window.RetichatTest.app.openChat(p), peer);
  const average = await A.page.evaluate((c) => window.RetichatTest.client.stampEstimate(c), COST);
  say(`a stamp of ${COST}: about ${average.toFixed(1)} s on this device`);

  // ---- A DM: the time and Cancel, in both tabs; Cancel in the other -------
  let text = null;
  let from = 0;
  for (let attempt = 1; attempt <= 4 && !text; attempt++) {
    const t = `cancel me (${attempt})`;
    from = await eventCount();
    await A.page.evaluate(([p, t]) => window.RetichatTest.send(p, t), [peer, t]);
    await until(async () => (await rowOf(B, t))?.controls === 'visible' || (await peerGot(t, from)), { timeout: 20000, what: `"${t}" stamping in B` });
    if (!(await peerGot(t, from)) && (await rowOf(B, t))?.controls === 'visible') text = t;
    else say('its stamp was done before it could be cancelled: sent again');
  }
  if (!text) throw new Error('no send was caught in the middle of its stamp');
  for (const t of [A, B]) {
    const r = await rowOf(t, text);
    check(r.mark === 'stamping' && r.controls === 'visible' && r.cancel, `${t.name}: the stamping mark, the time and Cancel, from the start (average over 5 s)`);
    check(/^Its stamp takes about \d+ seconds? on this device, on average\.$/.test(r.said ?? ''), `${t.name}: "${r.said}"`);
  }
  await until(async () => /\d+:\d\d so far/.test((await rowOf(B, text))?.ran ?? ''), { timeout: 10000, what: 'the running time in B' });
  const first = (await rowOf(B, text)).ran;
  await wait(2200);
  const later = (await rowOf(B, text))?.ran;
  say(`running time: ${first} then ${later}`);
  const secs = (s) => { const m = /(\d+):(\d\d)/.exec(s ?? ''); return m ? Number(m[1]) * 60 + Number(m[2]) : NaN; };
  check(secs(later) - secs(first) >= 1 || (await peerGot(text, from)), 'the running time counts up (m:ss, never a countdown)');
  if (!(await peerGot(text, from))) {
    await B.page.locator('.msg-row', { hasText: text }).locator('.msg-stamp-cancel').click();
    say('Cancel pressed in B');
    for (const t of [A, B]) {
      await until(async () => (await rowOf(t, text))?.mark === 'failed', { timeout: 10000, what: `${t.name}: not sent` });
      const r = await rowOf(t, text);
      check(r.note === 'Not sent: its stamp was cancelled' && r.controls === null, `${t.name}: marked not sent, "${r.note}", the controls gone`);
    }
    await wait(4000);
    check(!(await peerGot(text, from)), 'nothing reached the peer');
    check((await A.page.evaluate(([p, t]) => (window.RetichatTest.messages(p) || []).filter((m) => m.content === t).map((m) => [m.status, m.sendError]), [peer, text])).join() === 'failed,its stamp was cancelled', 'the record: failed, its stamp was cancelled');
  }

  // ---- A short average: the controls once the work has run 5 seconds -----
  {
    const t = 'shown after 5 seconds';
    await A.page.evaluate(([p, t]) => window.RetichatTest.send(p, t), [peer, t]);
    await until(async () => (await rowOf(A, t))?.mark === 'stamping', { timeout: 20000, what: 'a second stamp' });
    // The session says a short average, and a start 3 seconds ago (what a
    // stamp of a low cost that has run that long says).
    const shown = await A.page.evaluate((t) => {
      const real = window.RetichatTest.client.stampShown;
      const row = [...document.querySelectorAll('.msg-row[data-msg-id]')].reverse().find((el) => el.textContent.includes(t));
      const id = row.getAttribute('data-msg-id');
      window.RetichatTest.client.stampShown = (m) => (m === id ? { cost: 20, estimate: 2, started: Date.now() - 3000 } : real(m));
      window.RetichatTest.app._syncStampControls();
      const at = performance.now();
      return { id, at, now: getComputedStyle(row.querySelector('.msg-stamp')).visibility };
    }, t);
    check(shown.now === 'hidden', 'a 2-second average, 3 seconds run: not shown yet');
    await wait(2600);
    check((await rowOf(A, t))?.controls === 'visible', 'shown once its work has run 5 seconds');
    await A.page.locator('.msg-row', { hasText: t }).locator('.msg-stamp-cancel').click();
    await until(async () => (await rowOf(A, t))?.mark === 'failed', { timeout: 10000, what: 'the second not sent' });
  }

  // ---- A channel post's stamp ----------------------------------------------
  const channel = 'stamp-cancel-check';
  await A.page.evaluate((c) => window.RetichatTest.joinChannel(c), channel);
  await A.page.evaluate((c) => window.RetichatTest.app.openChat(c), channel);
  const postText = 'a post whose stamp is cancelled';
  A.page.evaluate(([c, t]) => window.RetichatTest.postChannel(c, t).catch(() => null), [channel, postText]);
  await until(async () => (await rowOf(A, postText))?.controls === 'visible', { timeout: 30000, what: "the post's stamp controls" });
  check(true, "a channel post shows its stamp's time and Cancel");
  await A.page.locator('.msg-row', { hasText: postText }).locator('.msg-stamp-cancel').click();
  await until(async () => (await rowOf(A, postText))?.mark === 'failed', { timeout: 10000, what: 'the post not sent' });
  check((await rowOf(A, postText)).note === 'Not sent: its stamp was cancelled', `the post: "${(await rowOf(A, postText)).note}"`);
} catch (e) {
  fails++;
  say('FAIL', e?.message ?? e);
} finally {
  if (fails) for (const t of tabs) say('--- tab', t.name, ':\n  ' + t.logs.filter((l) => !/messages for|^log   \[|^table |📬|📡/.test(l)).slice(-30).join('\n  '));
  await b.close();
  say(fails ? `${fails} failure(s)` : 'all passed');
}
