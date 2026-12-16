#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The LXMF end-to-end run, in one command:
//
//   node lxmf-tests/e2e/run.js              the scenario under Node
//   node lxmf-tests/e2e/run.js --browser    the scenario in a real browser page
//
// It starts, each in its own folder under one work folder:
//   - a PHP node: a copy of Reticulum-post's php/src under `php -S`, on SQLite;
//   - a stock rnsd with Reticulum-post's PostInterface (poll mode) joining it
//     to the node, and a TCP server interface;
//   - a stock LXMF peer (peer.py) and a stock lxmd propagation node, each on
//     its own RNS config folder, through rnsd.
// Then it runs scenario.js against them, and stops everything.
//
// Environment: RETICULUM_POST (a Reticulum-post checkout, for php/src and
// PostInterface.py; by default ../Reticulum-post), E2E_DIR (the work
// folder; a new temporary one by default), RETICULUM_VENV (the Python
// environment whose rns and lxmf the run uses; by default ../.venv; nothing
// is written to it), PHP_BINARY (default `php`). No RNS instance ever uses
// ~/.reticulum.
//
// Every check passes with rns 1.5.2 and lxmf 1.1.1. With rns 1.6.2 and lxmf
// 1.3.2 the run stops at opp-largest, 295 bytes of content that the stock
// peer is told to send opportunistically: lxmf 1.3.2 does that up to 287
// bytes, and sends this one over a link.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync, copyFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const post = path.resolve(process.env.RETICULUM_POST || path.join(repo, '..', 'Reticulum-post'));
const venv = path.resolve(process.env.RETICULUM_VENV || path.join(repo, '..', '.venv'));
const phpBinary = process.env.PHP_BINARY || 'php';
const browserMode = process.argv.includes('--browser');
const work = process.env.E2E_DIR ? path.resolve(process.env.E2E_DIR) : mkdtempSync(path.join(os.tmpdir(), 'retichat-lxmf-e2e-'));
mkdirSync(work, { recursive: true });
const children = [];

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function start(name, command, args, { cwd = work, env = {}, pipeStdout = false } = {}) {
  const out = createWriteStream(path.join(work, `${name}.log`));
  const child = spawn(command, args, { stdio: [pipeStdout ? 'pipe' : 'ignore', 'pipe', 'pipe'], cwd, env: { ...process.env, PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1', ...env } });
  if (!pipeStdout) child.stdout.pipe(out);
  child.stderr.pipe(out);
  child.on('exit', (code, signal) => out.write(`\n[exited: code ${code}, signal ${signal}]\n`));
  children.push(child);
  return child;
}

async function stopAll() {
  for (const child of children) if (child.exitCode === null) child.kill('SIGTERM');
  await new Promise((r) => setTimeout(r, 1500));
  for (const child of children) if (child.exitCode === null) child.kill('SIGKILL');
}

async function waitFor(what, seconds, check) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    try {
      const value = await check();
      if (value) return value;
    } catch {
      // not ready yet
    }
    if (Date.now() > deadline) throw new Error(`${what}: not within ${seconds} s`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

const health = async (url) => {
  const resp = await fetch(`${url}/health`);
  return resp.ok ? resp.json() : null;
};

/** The peer's control: commands as JSON lines on its stdin, events from its stdout. */
class PeerControl {
  constructor(child, logFile) {
    this.child = child;
    this.events = [];
    this.all = [];
    this.waiters = [];
    const log = createWriteStream(logFile);
    readline.createInterface({ input: child.stdout }).on('line', (line) => {
      log.write(line + '\n');
      let event;
      try {
        event = JSON.parse(line);
      } catch {
        return;
      }
      if (event.event === 'error') console.error(`  [peer] ${event.message}`);
      this.all.push(event);
      this.events.push(event);
      this._wake();
    });
  }

  _wake() {
    for (const w of [...this.waiters]) {
      const i = this.events.findIndex((e) => e.event === w.name && w.where(e));
      if (i >= 0) {
        const [event] = this.events.splice(i, 1);
        this.waiters.splice(this.waiters.indexOf(w), 1);
        clearTimeout(w.timer);
        w.resolve(event);
      }
    }
  }

  command(obj) {
    this.child.stdin.write(JSON.stringify(obj) + '\n');
    return Promise.resolve();
  }

  next(name, { where = () => true, seconds = 60 } = {}) {
    return new Promise((resolve, reject) => {
      const w = { name, where, resolve };
      w.timer = setTimeout(() => {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        reject(new Error(`the peer said no "${name}" within ${seconds} s`));
      }, seconds * 1000);
      this.waiters.push(w);
      this._wake();
    });
  }
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.json': 'application/json' };

/** The page's server: the repository's lib/ and lxmf-tests/ files, and the peer's control. */
function servePage(port, peer, nodeUrl) {
  let resolveResult;
  const result = new Promise((resolve) => {
    resolveResult = resolve;
  });
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    const body = await new Promise((resolve) => {
      let data = '';
      req.on('data', (c) => (data += c));
      req.on('end', () => resolve(data));
    });
    const json = (status, value) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(value));
    };
    if (url.pathname === '/e2e/config') return json(200, { node: nodeUrl });
    if (url.pathname === '/e2e/command' && req.method === 'POST') {
      await peer.command(JSON.parse(body));
      return json(200, { ok: true });
    }
    if (url.pathname === '/e2e/events') return json(200, peer.all.slice(Number(url.searchParams.get('from') || 0)));
    if (url.pathname === '/e2e/say' && req.method === 'POST') {
      console.log(`  [page] ${JSON.parse(body).line}`);
      return json(200, {});
    }
    if (url.pathname === '/e2e/result' && req.method === 'POST') {
      json(200, {});
      return resolveResult(JSON.parse(body));
    }
    const file = path.normalize(path.join(repo, decodeURIComponent(url.pathname)));
    const allowed = [path.join(repo, 'lib') + path.sep, path.join(repo, 'lxmf-tests') + path.sep];
    if (!allowed.some((dir) => file.startsWith(dir)) || !existsSync(file)) {
      res.writeHead(404);
      return res.end('not found');
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(readFileSync(file));
  });
  server.listen(port, '127.0.0.1');
  return { server, result };
}

// rnsd has no PostInterface of its own: started with its config folder's
// interfaces/ empty, it logs that it "Could not locate external interface
// module" there, and loads none. So the one it runs is the copy put there.
// This checks that copy against the source, and rnsd's log for loading it.
function checkPostInterfaceLoaded(rnsdDir, source) {
  const copy = path.join(rnsdDir, 'interfaces', 'PostInterface.py');
  const digest = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
  if (digest(copy) !== digest(source)) throw new Error(`rnsd's PostInterface.py is not a copy of ${source}`);
  const log = readFileSync(path.join(work, 'rnsd.log'), 'utf8');
  const from = log.split('\n').map((l) => /Loading external interface "PostInterface\.py" from "([^"]+)"/.exec(l)).find(Boolean);
  if (!from || realpathSync(from[1]) !== realpathSync(path.dirname(copy))) {
    throw new Error("rnsd's log does not show it loading PostInterface.py from its own config folder");
  }
  console.log(`rnsd: loaded PostInterface.py from its config folder, a copy of ${source} (sha256 ${digest(copy).slice(0, 12)}…)`);
}

async function main() {
  console.log(`work folder: ${work}`);
  const [phpPort, tcpPort, pagePort] = [await freePort(), await freePort(), await freePort()];
  const nodeUrl = `http://127.0.0.1:${phpPort}`;

  // The PHP node.
  const nodeDir = path.join(work, 'php');
  cpSync(path.join(post, 'php', 'src'), path.join(nodeDir, 'src'), { recursive: true });
  writeFileSync(
    path.join(nodeDir, 'src', 'config.toml'),
    [`host_url = "${nodeUrl}"`, '[storage]', 'backend = "sqlite"', `sqlite_path = "${path.join(nodeDir, 'node.sqlite')}"`, `log_path = "${path.join(nodeDir, 'router.log')}"`, '[maintenance]', 'interface_stale_after_seconds = 60', ''].join('\n'),
  );
  start('php', phpBinary, ['-S', `127.0.0.1:${phpPort}`, '-t', path.join(nodeDir, 'src'), path.join(nodeDir, 'src', 'index.php')], { cwd: nodeDir });
  await waitFor('the PHP node answering /health', 20, () => health(nodeUrl));
  console.log(`PHP node: ${nodeUrl}`);

  // rnsd, joined to the node by PostInterface, with a TCP server for the stock programs.
  const rnsdDir = path.join(work, 'rnsd');
  mkdirSync(path.join(rnsdDir, 'interfaces'), { recursive: true });
  copyFileSync(path.join(post, 'python', 'RNS', 'Interfaces', 'PostInterface.py'), path.join(rnsdDir, 'interfaces', 'PostInterface.py'));
  writeFileSync(
    path.join(rnsdDir, 'config'),
    ['[reticulum]', '  enable_transport = True', '  share_instance = No', '[logging]', '  loglevel = 4', '[interfaces]', '  [[Stock Port]]', '    type = TCPServerInterface', '    enabled = yes', '    listen_ip = 127.0.0.1', `    listen_port = ${tcpPort}`, '  [[PHP Node]]', '    type = PostInterface', '    enabled = yes', `    node_url = ${nodeUrl}`, '    mode = gateway', ''].join('\n'),
  );
  start('rnsd', path.join(venv, 'bin', 'rnsd'), ['--config', rnsdDir]);
  await waitFor("rnsd's PostInterface registering at the node", 30, async () => {
    const h = await health(nodeUrl);
    return h && h.php_interface_registry.summary.online >= 1;
  });
  console.log('rnsd: registered at the PHP node');
  checkPostInterfaceLoaded(rnsdDir, path.join(post, 'python', 'RNS', 'Interfaces', 'PostInterface.py'));

  // The stock LXMF peer, then lxmd, whose start announce the peer hears.
  const peerChild = start('peer', path.join(venv, 'bin', 'python'), ['-I', '-B', path.join(here, 'peer.py'), path.join(work, 'peer'), String(tcpPort)], { pipeStdout: true });
  const peer = new PeerControl(peerChild, path.join(work, 'peer-events.log'));
  await peer.next('ready', { seconds: 60 }).then((e) => {
    peer.events.unshift(e); // the scenario reads it too
  });
  const lxmdDir = path.join(work, 'lxmd');
  const lxmdRns = path.join(work, 'lxmd-rns');
  mkdirSync(lxmdDir, { recursive: true });
  mkdirSync(lxmdRns, { recursive: true });
  writeFileSync(
    path.join(lxmdDir, 'config'),
    ['[propagation]', 'enable_node = yes', 'node_name = E2E node', 'announce_at_start = yes', 'autopeer = no', 'propagation_stamp_cost_target = 12', 'propagation_stamp_cost_flexibility = 3', 'auth_required = no', '[lxmf]', 'display_name = E2E node', 'announce_at_start = no', '[logging]', 'loglevel = 4', ''].join('\n'),
  );
  writeFileSync(
    path.join(lxmdRns, 'config'),
    ['[reticulum]', '  enable_transport = False', '  share_instance = No', '[logging]', '  loglevel = 3', '[interfaces]', '  [[To rnsd]]', '    type = TCPClientInterface', '    enabled = yes', '    target_host = 127.0.0.1', `    target_port = ${tcpPort}`, ''].join('\n'),
  );
  start('lxmd', path.join(venv, 'bin', 'lxmd'), ['--config', lxmdDir, '--rnsconfig', lxmdRns]);

  let outcome;
  if (browserMode) {
    const page = servePage(pagePort, peer, nodeUrl);
    const pageUrl = `http://127.0.0.1:${pagePort}/lxmf-tests/e2e/page.html`;
    console.log(`open this page in a browser: ${pageUrl}`);
    outcome = await Promise.race([page.result, new Promise((r) => setTimeout(() => r({ error: 'the page sent no result within 40 minutes' }), 40 * 60 * 1000))]);
    page.server.close();
  } else {
    const { runScenarioOnce } = await import('./scenario.js');
    try {
      outcome = await runScenarioOnce({ url: nodeUrl, peer, say: (line) => console.log(`  ${line}`) });
    } catch (error) {
      outcome = { error: error.message };
    }
  }
  await peer.command({ cmd: 'quit' });
  await stopAll();
  // The gateway's packets too long for the PHP node, as evidence for any
  // finding: refused by the node with the whole upload, or dropped on their
  // own by PostInterface before it uploads (spec/POST.md §2, §10.2).
  const rnsdLog = readFileSync(path.join(work, 'rnsd.log'), 'utf8').split('\n');
  const refused = rnsdLog.filter((l) => /packet too large/.test(l));
  const dropped = rnsdLog.filter((l) => /Dropped an outgoing packet of \d+ bytes/.test(l));
  if (refused.length) console.log(`\nnote: the PHP node refused ${refused.length} upload(s) of the gateway for a packet over max_packet_bytes, for example:\n  ${refused[0].trim()}`);
  if (dropped.length) console.log(`\nnote: the gateway's PostInterface dropped ${dropped.length} packet(s) over the node's max_packet_bytes, for example:\n  ${dropped[0].trim()}`);
  if (outcome.error) {
    console.log(`\nFAILED: ${outcome.error}\nlogs: ${work}`);
    process.exit(1);
  }
  const passed = outcome.results.filter((r) => r.ok).length;
  const findings = outcome.results.filter((r) => r.finding);
  console.log(`\nPASSED: ${passed} of ${outcome.results.length - findings.length} checks${browserMode ? ' in the browser' : ''}; ${findings.length} finding(s); ${outcome.violations.length} "Too slow" line(s)`);
  process.exit(0);
}

process.on('SIGINT', async () => {
  await stopAll();
  process.exit(130);
});

main().catch(async (error) => {
  console.error(`\nFAILED: ${error.message}\nlogs: ${work}`);
  await stopAll();
  process.exit(1);
});
