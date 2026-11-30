// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The composer in a tab that is a window onto the session: typed, Enter,
// the question for a stamp above the max setting (§8.4), and both tabs.
import { browser, tab, until, createIdentity, command, events, wait, peerAsks } from './lib.mjs';
const [url, rfedNode] = process.argv.slice(2);
const info = await (await fetch(new URL('/e2e/info', url))).json();
const peer = info.peer.destination;
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
let fails = 0;
const check = (ok, what) => { console.log(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
const markIn = (t, text) => t.page.evaluate((text) => [...document.querySelectorAll('.msg-row[data-msg-id]')].reverse().find((el) => el.textContent.includes(text))?.querySelector('.msg-status')?.getAttribute('data-msg-status') ?? null, text);
// A stamp above the max stamp setting (20), which the composer asks about.
await peerAsks(url, 24);
const { b, context } = await browser({ rfedNode });
try {
  const A = await tab(context, url, 'A');
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')));
  await createIdentity(A);
  await until(async () => (await A.page.evaluate(() => window.RetichatTest?.client?.status)) === 'online', { timeout: 60000 });
  await A.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => A.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000 });
  await A.page.evaluate((p) => window.RetichatTest.app.openChat(p), peer);
  const B = await tab(context, url, 'B');
  await until(async () => (await B.page.evaluate(() => window.RetichatTest?.client?.status)) === 'online', { timeout: 30000 });
  await B.page.evaluate((p) => window.RetichatTest.app.openChat(p), peer);
  const asked = [];
  B.page.on('dialog', async (d) => { asked.push(d.message()); await d.accept(); });
  const from = (await events(url)).length;
  const text = 'typed in tab B, above the max';
  await B.page.fill('#composer-input', text);
  await B.page.press('#composer-input', 'Enter');
  await until(() => asked.length > 0, { timeout: 10000, what: 'the question' });
  console.log('asked:', JSON.stringify(asked[0]));
  check(/stamp of cost 24/.test(asked[0]) && /max stamp of 20/.test(asked[0]) && /on this device/.test(asked[0]), 'B asked first, with the cost, the max and the time it takes here');
  await until(async () => (await markIn(A, text)) !== null && (await markIn(B, text)) !== null, { timeout: 10000, what: 'the row in both tabs' });
  console.log('marks while stamping: A', await markIn(A, text), 'B', await markIn(B, text));
  check(['stamping', 'sending', 'queued'].includes(await markIn(A, text)), 'A draws the message B sent');
  check((await B.page.inputValue('#composer-input')) === '', "B's composer emptied");
  await until(async () => (await events(url)).slice(from).some((e) => e.event === 'message' && e.content?.startsWith(hex(text))), { timeout: 120000, what: 'the peer to get it' });
  check(true, 'the peer got it');
  await until(async () => (await markIn(A, text)) === 'proved' && (await markIn(B, text)) === 'proved', { timeout: 30000, what: 'delivered marks' });
  check(true, 'both tabs draw it delivered');
  // The peer's answer, in both open chats.
  const reply = 'the peer answers both tabs';
  await command(url, { cmd: 'send', to: await A.page.evaluate(() => window.RetichatTest.identity().lxmfDest), text: reply, method: 'direct', tag: 'ui' });
  await until(async () => (await A.page.evaluate((r) => document.body.innerText.includes(r), reply)) && (await B.page.evaluate((r) => document.body.innerText.includes(r), reply)), { timeout: 90000, what: "the peer's answer drawn in both" });
  check(true, "the peer's answer is drawn in both open chats");
} catch (e) {
  fails++;
  console.log('FAIL', e?.message ?? e);
} finally {
  await b.close();
  console.log(fails ? `${fails} failure(s)` : 'all passed');
}
