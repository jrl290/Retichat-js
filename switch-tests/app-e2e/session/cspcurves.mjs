// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The small curve library under the site's Content-Security-Policy
// (LXMF_BEHAVIOUR.md §11.2): the client served with .htaccess's policy on
// index.html and on lib/session_worker.js, as the site serves it, in a
// browser whose WebCrypto refuses Ed25519 and X25519 (in the page by an init
// script, in the shared worker by a copy of its script that imports the
// refusal first). The page and the worker each load the library from this
// origin under `script-src 'self'`, nothing is refused, and an identity is
// made on it in the worker. No rig: no exchange is reached.
import http from 'node:http';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { browser, tab, until, createIdentity } from './lib.mjs';

const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const csp = /Header set Content-Security-Policy "([^"]+)"/.exec(readFileSync(path.join(repo, '.htaccess'), 'utf8'))[1];
const SP = process.env.SESSION_RUNS_DIR || path.join(os.tmpdir(), 'retichat-session-runs');
const root = path.join(SP, 'cspcurves-client');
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
rmSync(root, { recursive: true, force: true });
mkdirSync(root, { recursive: true });
for (const name of ['index.html', 'app.js', 'style.css', 'retichat-icon.png', 'lib']) cpSync(path.join(repo, name), path.join(root, name), { recursive: true });
writeFileSync(path.join(root, 'lib', '__refuse_curves.js'), REFUSE);
const workerFile = path.join(root, 'lib', 'session_worker.js');
writeFileSync(workerFile, `import './__refuse_curves.js';\n${readFileSync(workerFile, 'utf8')}`);

const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.json': 'application/json' };
const withCsp = new Set(['index.html', 'session_worker.js']);
const served = [];
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  served.push(url.pathname);
  // An exchange the policy does not allow, which nothing answers: the run needs none.
  if (url.pathname === '/config.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ exchangeUrl: 'http://127.0.0.1:9' })); }
  const file = path.join(root, url.pathname === '/' ? 'index.html' : decodeURIComponent(url.pathname));
  if (!file.startsWith(root) || !existsSync(file) || !statSync(file).isFile()) { res.writeHead(404); return res.end(); }
  const headers = { 'content-type': types[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' };
  if (withCsp.has(path.basename(file))) headers['content-security-policy'] = csp;
  res.writeHead(200, headers);
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${server.address().port}/`;
const { b, context } = await browser({});
await context.addInitScript({ content: REFUSE });
let fails = 0;
const check = (ok, what) => { console.log(ok ? 'PASS' : 'FAIL', what); if (!ok) fails++; };
try {
  const A = await tab(context, url, 'A');
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  const lines = () => A.logs.filter((l) => l.includes("this browser's WebCrypto lacks X25519 and Ed25519: they come from the small library"));
  check(lines().some((l) => !l.includes('[worker]')), 'the page loaded the library under its policy');
  await createIdentity(A);
  await until(async () => Boolean(await A.page.evaluate(() => window.RetichatTest?.identity?.()?.lxmfDest)), { timeout: 30000, what: 'an identity' });
  await until(() => lines().some((l) => l.includes('[worker]')), { timeout: 15000, what: 'the worker to say so' }).catch(() => null);
  check(lines().some((l) => l.includes('[worker]')), "the session's worker loaded the library under the policy from its own script's headers");
  check(Boolean(await A.page.evaluate(() => window.RetichatTest.identity().lxmfDest)), 'an identity was made on the library, in the worker');
  // The browser's own refusals of a script (the exchange this config names
  // is refused by connect-src, by design, and said as such).
  const refused = A.logs.filter((l) => /Refused to (load|execute)/i.test(l) && /script/i.test(l));
  check(refused.length === 0, `no script of the client's was refused by the policy${refused.length ? `: ${refused.join(' | ').slice(0, 300)}` : ''}`);
  check(served.some((p) => p.endsWith('/lib/reticulum/vendor/noble-curves/ed25519.js')), 'the library came from this origin');
  check(served.includes('/lib/too_old.js'), 'lib/too_old.js loads under the policy too');
} catch (e) {
  fails++;
  console.log('FAIL', e?.message ?? e);
} finally {
  await b.close();
  server.close();
  rmSync(root, { recursive: true, force: true });
  console.log(fails ? `${fails} failure(s)` : 'all passed');
  if (fails) process.exitCode = 1;
}
