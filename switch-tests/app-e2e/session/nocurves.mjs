// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The real client in a browser whose WebCrypto lacks Ed25519 and X25519
// (LXMF_BEHAVIOUR.md §11.2), on the local rig (switch-tests/app-e2e/run.js):
// the curves are refused, with the NotSupportedError such a browser gives,
// in its pages and in the session's shared worker. The client loads the
// small library (lib/reticulum/vendor/, @noble/curves) and works:
// - a profile made with WebCrypto's curves opens with the same identity and
//   messages, sends a DM (delivered), gets one, and posts to a channel;
// - a new user makes an identity on the library, and does the same.
//
//   node switch-tests/app-e2e/session/nocurves.mjs <client url> <rfed identity>
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { persistentBrowser, tab, until, createIdentity, events, wait, peerAsks, command, serve } from './lib.mjs';

const [url, rfedNode] = process.argv.slice(2);
const base = url;
const info = await (await fetch(new URL('/e2e/info', base))).json();
const peer = info.peer.destination;
const SP = process.env.SESSION_RUNS_DIR || path.join(os.tmpdir(), 'retichat-session-runs');
mkdirSync(SP, { recursive: true });
const say = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
let fails = 0;
const check = (ok, what) => { say(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
const statusOf = (t) => t.page.evaluate(() => window.RetichatTest?.client?.status ?? null);
const mine = (t, text) => t.page.evaluate(([p, text]) => (window.RetichatTest.messages(p) || []).filter((m) => m.content === text).map((m) => ({ dir: m.dir, status: m.status })), [peer, text]);
const peerGot = async (text, from) => (await events(base)).slice(from).some((e) => e.event === 'message' && e.content?.startsWith(hex(text)));

// WebCrypto refusing the two curves, everything else as it is.
const REFUSE = `(() => {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle || subtle.__curvesRefused) return;
  const nameOf = (a) => String(typeof a === 'string' ? a : (a && a.name) || '').toLowerCase();
  const at = { importKey: (a) => nameOf(a[2]), generateKey: (a) => nameOf(a[0]), deriveBits: (a) => nameOf(a[0]), deriveKey: (a) => nameOf(a[0]), sign: (a) => nameOf(a[0]), verify: (a) => nameOf(a[0]), exportKey: (a) => nameOf(a[1] && a[1].algorithm) };
  for (const method of Object.keys(at)) {
    const real = subtle[method].bind(subtle);
    subtle[method] = (...args) => {
      const name = at[method](args);
      if (name === 'ed25519' || name === 'x25519') return Promise.reject(new DOMException('Unrecognized algorithm name', 'NotSupportedError'));
      return real(...args);
    };
  }
  subtle.__curvesRefused = true;
})();`;

// The pages get the refusal from an init script. A shared worker runs no
// init script, and the browser's request routing does not reach its
// script, so the rig serves a copy of this client (/e2e/serve) whose
// lib/session_worker.js imports the same refusal before anything else.
const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const copy = path.join(SP, 'nocurves-client');
function makeCopy() {
  rmSync(copy, { recursive: true, force: true });
  mkdirSync(copy, { recursive: true });
  for (const name of ['index.html', 'app.js', 'style.css', 'retichat-icon.png', 'lib']) cpSync(path.join(repo, name), path.join(copy, name), { recursive: true });
  writeFileSync(path.join(copy, 'lib', '__refuse_curves.js'), REFUSE);
  const worker = path.join(copy, 'lib', 'session_worker.js');
  writeFileSync(worker, `import './__refuse_curves.js';\n${readFileSync(worker, 'utf8')}`);
}
async function refuseCurves(context) {
  await context.addInitScript({ content: REFUSE });
}

const contexts = [];
const tabs = [];
async function open(dir, name, { refuse }) {
  const { context } = await persistentBrowser({ dir, rfedNode });
  contexts.push(context);
  const vendor = [];
  context.on('request', (r) => { if (r.url().includes('/lib/reticulum/vendor/')) vendor.push(new URL(r.url()).pathname); });
  if (refuse) await refuseCurves(context);
  const t = await tab(context, url, name);
  tabs.push(t);
  return { context, t, vendor };
}

async function works(t, label) {
  // A DM, delivered.
  const out = `${label}: a DM sent on the curve library`;
  const from = (await events(base)).length;
  say('sends:', await t.page.evaluate(([p, x]) => window.RetichatTest.send(p, x), [peer, out]));
  await until(async () => (await mine(t, out))[0]?.status === 'proved', { timeout: 60000, what: `"${out}" delivered` });
  check(await peerGot(out, from), `${label}: a DM goes, and is delivered`);
  // One from the peer, received.
  const me = await t.page.evaluate(() => window.RetichatTest.identity().lxmfDest);
  const back = `${label}: a DM from the peer`;
  await command(base, { cmd: 'send', to: me, text: back, method: 'opportunistic', tag: label });
  await until(async () => (await mine(t, back)).some((m) => m.dir === 'in'), { timeout: 60000, what: `"${back}" received` });
  check(true, `${label}: a DM from the peer is received`);
  // A channel post, which rfed takes.
  const channel = `nocurves-${label.replace(/\W+/g, '-')}-${Date.now().toString(36)}`;
  await t.page.evaluate((c) => window.RetichatTest.joinChannel(c), channel);
  const post = `${label}: a channel post on the curve library`;
  await t.page.evaluate(([c, x]) => window.RetichatTest.postChannel(c, x), [channel, post]);
  await until(() => t.page.evaluate(([c, x]) => window.RetichatTest.channelMessages(c).some((m) => m.content === x && m.status === 'sent'), [channel, post]), { timeout: 60000, what: 'the post sent' });
  check(true, `${label}: a channel post is sent`);
}

const libraryLines = (t) => t.logs.filter((l) => l.includes("this browser's WebCrypto lacks X25519 and Ed25519: they come from the small library"));

try {
  await peerAsks(base, 0);

  // ---- A profile made with WebCrypto's curves, opened without them ----
  const dir = path.join(SP, 'nocurves-profile');
  rmSync(dir, { recursive: true, force: true });
  let { context, t } = await open(dir, 'with curves', { refuse: false });
  await until(() => t.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(t);
  await until(async () => (await statusOf(t)) === 'online', { timeout: 90000, what: 'online' });
  const made = await t.page.evaluate(() => window.RetichatTest.identity());
  // The rig's PHP node may answer for the peer with an announce asking a
  // stamp of cost 24 (switch-tests/SESSION_NOTES.md): made, not asked about.
  await t.page.evaluate(() => window.RetichatTest.client.setMaxStampCost(30));
  await t.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => t.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000, what: "the peer's key" });
  const first = 'before: a DM sent with WebCrypto';
  await t.page.evaluate(([p, x]) => window.RetichatTest.send(p, x), [peer, first]);
  await until(async () => (await mine(t, first))[0]?.status === 'proved', { timeout: 60000, what: 'the first DM delivered' });
  await wait(1500);
  await context.close();

  makeCopy();
  say('serving:', JSON.stringify(await serve(base, copy)));
  let vendor;
  ({ context, t, vendor } = await open(dir, 'without curves', { refuse: true }));
  await until(async () => (await statusOf(t)) === 'online', { timeout: 90000, what: 'online without the curves' });
  check(await t.page.evaluate(() => !document.body.innerText.includes('too old')), 'no "too old" page');
  check((await t.page.evaluate(() => window.RetichatTest.identity().lxmfDest)) === made.lxmfDest, 'the same identity, opened on the library');
  check((await mine(t, first))[0]?.status === 'proved', 'its messages are there');
  // Said by the tab's check and by the session's worker, which makes every
  // key: each realm loads the library for itself.
  await until(() => libraryLines(t).some((l) => l.includes('[worker]')) && libraryLines(t).some((l) => !l.includes('[worker]')), { timeout: 10000, what: 'both to say so' }).catch(() => null);
  for (const l of libraryLines(t)) say('  said:', l.slice(0, 160));
  check(libraryLines(t).some((l) => l.includes('[worker]')), "the session's shared worker takes the curves from the library");
  check(libraryLines(t).some((l) => !l.includes('[worker]')), 'so does the tab, before it reads anything');
  say('library files fetched:', vendor.length, vendor.slice(0, 3).join(' '));
  check(vendor.some((p) => p.endsWith('/noble-curves/ed25519.js')), 'the library came from this site (lib/reticulum/vendor/)');
  await works(t, 'stored');
  await context.close();
  rmSync(dir, { recursive: true, force: true });

  // ---- A new user, without the curves from the start ----
  const fresh = path.join(SP, 'nocurves-fresh');
  rmSync(fresh, { recursive: true, force: true });
  ({ context, t } = await open(fresh, 'new, without curves', { refuse: true }));
  await until(() => t.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(t);
  await until(async () => (await statusOf(t)) === 'online', { timeout: 90000, what: 'online' });
  await t.page.evaluate(() => window.RetichatTest.client.setMaxStampCost(30));
  await t.page.evaluate((p) => window.RetichatTest.addPeer(p), peer);
  await until(() => t.page.evaluate((p) => window.RetichatTest.contacts().some((r) => r.destHash.startsWith(p.slice(0, 12)) && r.hasPublicKey), peer), { timeout: 30000, what: "the peer's key" });
  for (const l of libraryLines(t)) say('  said:', l.slice(0, 160));
  check(libraryLines(t).some((l) => l.includes('[worker]')), "the session's shared worker takes the curves from the library");
  await works(t, 'new');
  await context.close();
  rmSync(fresh, { recursive: true, force: true });
} catch (e) {
  fails++;
  say('FAIL', e?.message ?? e);
} finally {
  // The rig serves this checkout again.
  await serve(base, null).catch(() => {});
  rmSync(copy, { recursive: true, force: true });
  if (fails) for (const x of tabs) say('--- tab', x.name, ':\n  ' + x.logs.filter((l) => !/messages for|^log   \[|^table /.test(l)).slice(-50).join('\n  '));
  for (const c of contexts) await c.close().catch(() => {});
  rmSync(path.join(SP, 'nocurves-profile'), { recursive: true, force: true });
  rmSync(path.join(SP, 'nocurves-fresh'), { recursive: true, force: true });
  say(fails ? `${fails} failure(s)` : 'all passed');
}
