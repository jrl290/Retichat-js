// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Drives the web client in a real headless Chromium against the local rig
// (switch-tests/app-e2e/run.js), for the shared session's runs
// (switch-tests/SESSION_NOTES.md). Playwright and its Chromium are not this
// repository's: PLAYWRIGHT_DIR names a folder whose node_modules has them.
import { createRequire } from 'node:module';
import path from 'node:path';
const playwrightDir = process.env.PLAYWRIGHT_DIR || path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../../../test-harnesses/distro-pipeline');
const require = createRequire(path.join(playwrightDir, 'package.json'));
const { chromium } = require('playwright');

// Nothing but the local rig and the CDN of the import map ('buffer' from
// esm.sh, which the session's worker imports too): every other host name
// fails to resolve, in the pages and in their workers alike. A run that
// went to the default node (retichat.com, when config.json was not found)
// cannot reach it.
const ONLY_LOCAL = ['--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost , EXCLUDE esm.sh'];

export async function browser({ rfedNode, headless = true } = {}) {
  const b = await chromium.launch({ headless, args: ONLY_LOCAL });
  const context = await b.newContext();
  // Before any page script, the first time: the local RFed node, which the move carries into the session's storage.
  if (rfedNode) await context.addInitScript((hash) => { if (!localStorage.getItem('retichat_rfedNodeHash')) localStorage.setItem('retichat_rfedNodeHash', JSON.stringify(hash)); }, rfedNode);
  return { b, context };
}

export async function tab(context, url, name) {
  const page = await context.newPage();
  const logs = [];
  page.on('console', (m) => logs.push(`${m.type()} ${m.text()}`));
  page.on('pageerror', (e) => logs.push(`pageerror ${e.message}`));
  await page.goto(url);
  return { page, logs, name };
}

export const wait = (ms) => new Promise((r) => setTimeout(r, ms));

export async function until(fn, { timeout = 30000, every = 250, what = 'condition' } = {}) {
  const end = Date.now() + timeout;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await wait(every);
  }
}

export async function createIdentity(t) {
  await t.page.getByRole('button', { name: /Create New Identity/ }).click();
  await t.page.getByRole('button', { name: /Enter Retichat/ }).click();
}

export async function status(t) {
  return t.page.evaluate(() => ({ status: window.RetichatTest?.client?.status, mode: (window.RetichatTest?.client?._lxmf ? 'lxmf' : 'none'), id: window.RetichatTest?.identity?.()?.lxmfDest }));
}

export async function command(base, cmd) {
  const r = await fetch(new URL('/e2e/command', base), { method: 'POST', body: JSON.stringify(cmd) });
  return r.json();
}

export async function events(base) {
  return (await fetch(new URL('/e2e/events', base))).json();
}

export async function serve(base, dir, inject = null) {
  return (await fetch(new URL('/e2e/serve', base), { method: 'POST', body: JSON.stringify({ dir, inject }) })).json();
}

// An expression evaluated in the site's shared worker (the session), over
// the browser's DevTools protocol: `RetichatSession` is its handle there.
export async function workerEval(b, expression) {
  const cdp = await b.newBrowserCDPSession();
  try {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const workers = targetInfos.filter((x) => x.type === 'shared_worker');
    if (!workers.length) return { error: 'no shared worker' };
    const out = [];
    for (const t of workers) {
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: t.targetId, flatten: false });
      let id = 0;
      const call = (method, params) => new Promise((resolve) => {
        const my = ++id;
        const on = (ev) => {
          if (ev.sessionId !== sessionId) return;
          const msg = JSON.parse(ev.message);
          if (msg.id === my) { cdp.off('Target.receivedMessageFromTarget', on); resolve(msg); }
        };
        cdp.on('Target.receivedMessageFromTarget', on);
        cdp.send('Target.sendMessageToTarget', { sessionId, message: JSON.stringify({ id: my, method, params }) });
      });
      const r = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      out.push({ worker: t.title || t.url, value: r.result?.result?.value ?? r.result?.exceptionDetails?.exception?.description ?? r });
      await cdp.send('Target.detachFromTarget', { sessionId }).catch(() => {});
    }
    return out;
  } finally {
    await cdp.detach().catch(() => {});
  }
}

// A browser whose profile is kept in `dir`, so the session's storage
// outlives the browser: closing it ends the shared worker for good.
export async function persistentBrowser({ dir, rfedNode, headless = true } = {}) {
  const context = await chromium.launchPersistentContext(dir, { headless, args: ONLY_LOCAL });
  if (rfedNode) await context.addInitScript((hash) => { if (!localStorage.getItem('retichat_rfedNodeHash')) localStorage.setItem('retichat_rfedNodeHash', JSON.stringify(hash)); }, rfedNode);
  return { context };
}

// The rig's stock peer asks a stamp of `cost` (0: none), and announces it.
// The rig's PHP node may keep answering path requests with an announce it
// heard before (switch-tests/SESSION_NOTES.md), so a run sets the cost it
// needs before its client first asks for the peer's path.
export async function peerAsks(base, cost) {
  const count = async () => (await events(base)).length;
  let mark = await count();
  await command(base, { cmd: 'stamp_cost', cost });
  await until(async () => (await events(base)).slice(mark).some((e) => e.event === 'stamp_cost' && e.cost === cost), { timeout: 15000, what: "the peer's cost" });
  mark = await count();
  await command(base, { cmd: 'announce' });
  await until(async () => (await events(base)).slice(mark).some((e) => e.event === 'announced'), { timeout: 15000, what: "the peer's announce" });
}
