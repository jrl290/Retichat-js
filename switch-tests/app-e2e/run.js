// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The web client itself, end to end, on local nodes only: a PHP node
// (php -S, SQLite), stock rnsd 1.5.2 with Reticulum-post's PostInterface
// (gateway mode) and a TCP server, a stock LXMF 1.1.1 peer
// (lxmf-tests/e2e/peer.py) and a stock lxmd propagation node. It serves the
// web client (index.html, app.js, style.css, lib/) with a config.json that
// points at the PHP node, and the peer's control at /e2e/*, then stays up
// until it is stopped (Ctrl-C, or POST /e2e/stop). Nothing here reaches any
// other host.
//
//   node switch-tests/app-e2e/run.js
//
// Environment: RETICULUM_POST (a Reticulum-post checkout; by default
// ../Reticulum-post), RETICULUM_VENV (by default ../.venv), PHP_BINARY
// (default php), E2E_DIR (the work folder; a new temporary one by default).
// No RNS instance ever uses ~/.reticulum.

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
const peerScript = path.join(repo, 'lxmf-tests', 'e2e', 'peer.py');
const work = process.env.E2E_DIR ? path.resolve(process.env.E2E_DIR) : mkdtempSync(path.join(os.tmpdir(), 'retichat-app-e2e-'));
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
  const child = spawn(command, args, { stdio: [pipeStdout ? 'pipe' : 'ignore', 'pipe', 'pipe'], cwd, env: { ...process.env, PYTHONUNBUFFERED: '1', ...env } });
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
      for (const w of [...this.waiters]) {
        if (event.event === w.name && w.where(event)) {
          this.waiters.splice(this.waiters.indexOf(w), 1);
          clearTimeout(w.timer);
          w.resolve(event);
        }
      }
    });
  }

  command(obj) {
    this.child.stdin.write(JSON.stringify(obj) + '\n');
  }

  next(name, { where = () => true, seconds = 60, from = 0 } = {}) {
    const found = this.all.slice(from).find((e) => e.event === name && where(e));
    if (found) return Promise.resolve(found);
    return new Promise((resolve, reject) => {
      const w = { name, where, resolve };
      w.timer = setTimeout(() => {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        reject(new Error(`the peer said no "${name}" within ${seconds} s`));
      }, seconds * 1000);
      this.waiters.push(w);
    });
  }
}

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json', '.css': 'text/css; charset=utf-8', '.png': 'image/png',
};

/** The web client's files, its config.json, and the peer's control. */
function serveApp(port, { peer, info, onStop }) {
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
    if (url.pathname === '/config.json') return json(200, { exchangeUrl: info.nodeUrl, announceIntervalMs: 300000 });
    if (url.pathname === '/e2e/info') return json(200, info);
    if (url.pathname === '/e2e/command' && req.method === 'POST') {
      peer.command(JSON.parse(body));
      return json(200, { ok: true });
    }
    if (url.pathname === '/e2e/events') return json(200, peer.all.slice(Number(url.searchParams.get('from') || 0)));
    if (url.pathname === '/e2e/say' && req.method === 'POST') {
      console.log(`  [page] ${JSON.parse(body).line}`);
      return json(200, {});
    }
    if (url.pathname === '/e2e/stop' && req.method === 'POST') {
      json(200, {});
      return onStop();
    }
    const name = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname);
    const file = path.normalize(path.join(repo, name));
    const allowed = ['index.html', 'app.js', 'style.css', 'retichat-icon.png'].map((f) => path.join(repo, f));
    const ok = allowed.includes(file) || file.startsWith(path.join(repo, 'lib') + path.sep);
    if (!ok || !existsSync(file)) {
      res.writeHead(404);
      return res.end('not found');
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(readFileSync(file));
  });
  server.listen(port, '127.0.0.1');
  return server;
}

// rnsd has no PostInterface of its own (see lxmf-tests/e2e/run.js): the one it
// runs is the copy put in its config folder, checked here against the source.
function checkPostInterfaceLoaded(rnsdDir, source) {
  const copy = path.join(rnsdDir, 'interfaces', 'PostInterface.py');
  const digest = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
  if (digest(copy) !== digest(source)) throw new Error(`rnsd's PostInterface.py is not a copy of ${source}`);
  const log = readFileSync(path.join(work, 'rnsd.log'), 'utf8');
  const from = log.split('\n').map((l) => /Loading external interface "PostInterface\.py" from "([^"]+)"/.exec(l)).find(Boolean);
  if (!from || realpathSync(from[1]) !== realpathSync(path.dirname(copy))) throw new Error("rnsd's log does not show it loading PostInterface.py from its own config folder");
  console.log(`rnsd: loaded PostInterface.py from its config folder (sha256 ${digest(copy).slice(0, 12)}…)`);
}

async function main() {
  console.log(`work folder: ${work}`);
  const [phpPort, tcpPort, appPort] = [await freePort(), await freePort(), await freePort()];
  const nodeUrl = `http://127.0.0.1:${phpPort}`;

  const nodeDir = path.join(work, 'php');
  cpSync(path.join(post, 'php', 'src'), path.join(nodeDir, 'src'), { recursive: true });
  writeFileSync(
    path.join(nodeDir, 'src', 'config.toml'),
    [`host_url = "${nodeUrl}"`, '[storage]', 'backend = "sqlite"', `sqlite_path = "${path.join(nodeDir, 'node.sqlite')}"`, `log_path = "${path.join(nodeDir, 'router.log')}"`, '[maintenance]', 'interface_stale_after_seconds = 60', ''].join('\n'),
  );
  start('php', phpBinary, ['-S', `127.0.0.1:${phpPort}`, '-t', path.join(nodeDir, 'src'), path.join(nodeDir, 'src', 'index.php')], { cwd: nodeDir });
  await waitFor('the PHP node answering /health', 20, () => health(nodeUrl));
  console.log(`PHP node: ${nodeUrl}`);

  const rnsdDir = path.join(work, 'rnsd');
  mkdirSync(path.join(rnsdDir, 'interfaces'), { recursive: true });
  const source = path.join(post, 'python', 'RNS', 'Interfaces', 'PostInterface.py');
  copyFileSync(source, path.join(rnsdDir, 'interfaces', 'PostInterface.py'));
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
  checkPostInterfaceLoaded(rnsdDir, source);

  const peerChild = start('peer', path.join(venv, 'bin', 'python'), ['-I', peerScript, path.join(work, 'peer'), String(tcpPort)], { pipeStdout: true });
  const peer = new PeerControl(peerChild, path.join(work, 'peer-events.log'));
  const ready = await peer.next('ready', { seconds: 60 });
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
  const nodeAnnounce = await peer.next('node_announce', { seconds: 60 });
  peer.command({ cmd: 'set_node', destination: nodeAnnounce.destination });

  const info = { nodeUrl, peer: { destination: ready.destination, identity: ready.identity }, propagationNode: nodeAnnounce.destination };
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    peer.command({ cmd: 'quit' });
    server.close();
    await stopAll();
    console.log(`stopped; logs: ${work}`);
    process.exit(0);
  };
  const server = serveApp(appPort, { peer, info, onStop: stop });
  console.log(`stock peer: ${ready.destination}`);
  console.log(`propagation node (lxmd): ${nodeAnnounce.destination}`);
  console.log(`open the web client: http://127.0.0.1:${appPort}/`);
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

main().catch(async (error) => {
  console.error(`\nFAILED: ${error.message}\nlogs: ${work}`);
  await stopAll();
  process.exit(1);
});
