// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The client served with .htaccess's Content-Security-Policy on index.html
// and on lib/session_worker.js, its config.json naming an exchange the policy
// does not allow (another origin): the worker, under the policy, is refused,
// and the page says so, as today's page does.
import http from 'node:http';
import { readFileSync, existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { browser, tab, until, createIdentity, workerEval } from './lib.mjs';
const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const csp = /Header set Content-Security-Policy "([^"]+)"/.exec(readFileSync(path.join(repo, '.htaccess'), 'utf8'))[1];
// Another origin than the page's, so connect-src 'self' does not allow it; nothing listens there.
const blockedExchange = process.argv[2] || 'http://127.0.0.1:9';
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.json': 'application/json' };
const withCsp = new Set(['index.html', 'session_worker.js']);
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/config.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ exchangeUrl: blockedExchange })); }
  const file = path.join(repo, url.pathname === '/' ? 'index.html' : decodeURIComponent(url.pathname));
  if (!file.startsWith(repo) || !existsSync(file) || !statSync(file).isFile()) { res.writeHead(404); return res.end(); }
  const headers = { 'content-type': types[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' };
  if (withCsp.has(path.basename(file))) headers['content-security-policy'] = csp;
  res.writeHead(200, headers);
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${server.address().port}/`;
const { b, context } = await browser({});
try {
  const A = await tab(context, url, 'A');
  await until(() => A.page.evaluate(() => document.body.innerText.includes('Create New Identity')), { what: 'the welcome screen' });
  await createIdentity(A);
  await until(async () => (await A.page.evaluate(() => window.RetichatTest?.client?.exchangeBlocked ?? null)) !== null, { timeout: 30000, what: 'the exchange blocked' });
  const blocked = await A.page.evaluate(() => window.RetichatTest.client.exchangeBlocked);
  console.log('blocked:', JSON.stringify(blocked).slice(0, 200));
  const line = await A.page.evaluate(() => document.body.innerText.includes("This exchange is blocked by the page's security policy"));
  console.log(line ? 'PASS the page says the exchange is blocked by its policy, under the status dot' : 'FAIL the page does not say it');
  const refused = A.logs.some((l) => l.includes('[worker]') && l.includes('is blocked by this page\'s Content-Security-Policy'));
  console.log(refused ? 'PASS the browser refused the worker, which runs under the policy from its own script\'s headers' : 'FAIL the worker was not refused');
  if (!line || !refused) process.exitCode = 1;
} finally {
  await b.close();
  server.close();
}
