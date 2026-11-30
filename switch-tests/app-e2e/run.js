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
// (default php), E2E_DIR (the work folder; a new temporary one by default),
// RFED_POST_COST (the stamp cost the RFed node asks of a channel post; 8 by
// default, more to watch a post's stamp being made), APP_DIR (a folder to
// serve the web client from, such as an extracted git archive of another
// commit; by default this checkout), PHP_MAX_PACKET_BYTES (the PHP node's
// [http] max_packet_bytes, as a live node sets it; its own default when
// unset), PHP_RELAY (1: a second PHP node in front, which the web client
// uses, peered with the first, which alone has the gateway rnsd: as
// selectiv's node relays through retichat.com's).
//
// POST /e2e/serve {"dir": folder, "inject": script or null} serves the web
// client from another folder at the same origin, so a reload takes a user's
// profile from one client to another (an upgrade, or a rollback); "inject"
// is a script the page runs before anything else (/e2e/inject.js), such as
// one that takes WebCrypto's Ed25519 and X25519 away. Every file of a folder
// other than this checkout is served; of this checkout, only the client's.
// No RNS instance ever uses ~/.reticulum.

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync, copyFileSync } from 'node:fs';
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
// RFed's node in Python (RFed main), run as a black box like rnsd and lxmd:
// started, and read only through its log and status.json.
const rfedSource = path.resolve(process.env.RFED_PYTHON || path.join(repo, '..', 'RFed', 'python'));
const work = process.env.E2E_DIR ? path.resolve(process.env.E2E_DIR) : mkdtempSync(path.join(os.tmpdir(), 'retichat-app-e2e-'));
const postCost = Number.parseInt(process.env.RFED_POST_COST || '8', 10);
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
  // The RFed node first (SIGTERM closes the devices' links), then the rest,
  // each given up to 5 s to exit before it is killed.
  const stop = async (list) => {
    for (const child of list) if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    const deadline = Date.now() + 5000;
    while (list.some((c) => c.exitCode === null && c.signalCode === null) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
    for (const child of list) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  };
  await stop(children.filter((c) => c.rfed));
  await stop(children.filter((c) => !c.rfed));
}

/**
 * The RFed node (RFed main, Python): its own config folder and Reticulum
 * config folder (never ~/.reticulum), on rnsd's TCP port, no AutoInterface,
 * share_instance off; the NAS node's settings without its peers, and its
 * propagation kept apart from lxmd's. Resolves to its status.json once its
 * log says it is up.
 */
async function startRfed(tcpPort) {
  const dir = path.join(work, 'rfed-node');
  mkdirSync(path.join(dir, 'reticulum'), { recursive: true });
  writeFileSync(
    path.join(dir, 'config'),
    ['[node]', 'name = rfed', '', '[policy.default]', `stamp_cost = ${postCost}`, 'stamp_flexibility = 3', '', '[propagation]', 'autopeer = no', ''].join('\n'),
  );
  writeFileSync(
    path.join(dir, 'reticulum', 'config'),
    ['[reticulum]', '  enable_transport = No', '  share_instance = No', '  panic_on_interface_error = No', '  discover_interfaces = No', '[logging]', '  loglevel = 4', '[interfaces]', '  [[To rnsd]]', '    type = TCPClientInterface', '    enabled = Yes', '    target_host = 127.0.0.1', `    target_port = ${tcpPort}`, ''].join('\n'),
  );
  const log = path.join(dir, 'rfed.log');
  const child = start('rfed', path.join(venv, 'bin', 'python'), ['-m', 'rfed', '--config', dir, '--rnsconfig', path.join(dir, 'reticulum'), '--logfile', log], { cwd: dir, env: { PYTHONPATH: rfedSource } });
  child.rfed = true;
  await waitFor('the RFed node saying it is up', 60, () => existsSync(log) && /RFed node \S+ is up/.test(readFileSync(log, 'utf8')));
  const status = await waitFor("the RFed node's status.json", 20, () => JSON.parse(readFileSync(path.join(dir, 'status.json'), 'utf8')));
  return { dir, log, status };
}

/** After the run: the node's log and status kept in the work folder, its folder (its identity) deleted. */
function removeRfed(rfed) {
  if (!rfed) return;
  for (const name of ['rfed.log', 'status.json']) {
    const from = path.join(rfed.dir, name);
    if (existsSync(from)) copyFileSync(from, path.join(work, `rfed-node-${name}`));
  }
  rmSync(rfed.dir, { recursive: true, force: true });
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
  '.json': 'application/json', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json', '.wasm': 'application/wasm', '.woff2': 'font/woff2',
};
// Where the web client is served from (APP_DIR, or POST /e2e/serve), and the
// script put in front of its page.
const served = { dir: process.env.APP_DIR ? path.resolve(process.env.APP_DIR) : repo, inject: null };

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
    if (url.pathname === '/config.json') return json(200, { exchangeUrl: info.clientNodeUrl ?? info.nodeUrl, announceIntervalMs: 300000 });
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
    if (url.pathname === '/e2e/serve' && req.method === 'POST') {
      const { dir, inject = null } = JSON.parse(body || '{}');
      const folder = dir ? path.resolve(dir) : repo;
      if (!existsSync(path.join(folder, 'index.html'))) return json(400, { error: `no index.html in ${folder}` });
      served.dir = folder;
      served.inject = inject;
      console.log(`  [rig] serving the web client from ${folder}${inject ? ', with a script in front' : ''}`);
      return json(200, { dir: folder, inject: Boolean(inject) });
    }
    if (url.pathname === '/e2e/inject.js') {
      res.writeHead(200, { 'Content-Type': TYPES['.js'], 'Cache-Control': 'no-store' });
      return res.end(served.inject ?? '');
    }
    const root = served.dir;
    const name = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname);
    const file = path.normalize(path.join(root, name));
    const allowed = ['index.html', 'app.js', 'style.css', 'retichat-icon.png'].map((f) => path.join(repo, f));
    const ok = root === repo
      ? allowed.includes(file) || file.startsWith(path.join(repo, 'lib') + path.sep)
      : file.startsWith(root + path.sep) && !path.relative(root, file).split(path.sep).some((part) => part.startsWith('.'));
    if (!ok || !existsSync(file) || !statSync(file).isFile()) {
      res.writeHead(404);
      return res.end('not found');
    }
    let content = readFileSync(file);
    if (served.inject && file === path.join(root, 'index.html')) {
      content = Buffer.from(content.toString('utf8').replace(/<head([^>]*)>/i, (head) => `${head}\n<script src="/e2e/inject.js"></script>`));
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(content);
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
  const maxPacketBytes = process.env.PHP_MAX_PACKET_BYTES ? Number.parseInt(process.env.PHP_MAX_PACKET_BYTES, 10) : null;
  const relayed = process.env.PHP_RELAY === '1';
  const frontPort = relayed ? await freePort() : null;
  const frontUrl = relayed ? `http://127.0.0.1:${frontPort}` : null;

  // A PHP node: its own copy of php/src and SQLite; with a peer, an
  // [interfaces] entry naming it, as the live nodes are laid out.
  const phpNode = (name, url, port, peer = null) => {
    const dir = path.join(work, name);
    cpSync(path.join(post, 'php', 'src'), path.join(dir, 'src'), { recursive: true });
    writeFileSync(
      path.join(dir, 'src', 'config.toml'),
      [
        `host_url = "${url}"`,
        '[storage]', 'backend = "sqlite"', `sqlite_path = "${path.join(dir, 'node.sqlite')}"`, `log_path = "${path.join(dir, 'router.log')}"`,
        ...(maxPacketBytes ? ['[http]', 'idle_exchange_interval_ms = 1000', 'max_batch_packets = 64', `max_packet_bytes = ${maxPacketBytes}`] : []),
        '[maintenance]', 'interface_stale_after_seconds = 60',
        ...(peer ? ['[interfaces]', `[[${peer.name}]]`, 'type = PostInterface', 'enabled = yes', `node_url = "${peer.url}"`, `wake_url = "${url}/v1/wake"`, 'bitrate = 62500', 'mtu = 500'] : []),
        '',
      ].join('\n'),
    );
    start(name, phpBinary, ['-S', `127.0.0.1:${port}`, '-t', path.join(dir, 'src'), path.join(dir, 'src', 'index.php')], { cwd: dir });
    return dir;
  };
  const nodeDir = phpNode('php', nodeUrl, phpPort, relayed ? { name: 'FrontNode', url: frontUrl } : null);
  await waitFor('the PHP node answering /health', 20, () => health(nodeUrl));
  console.log(`PHP node: ${nodeUrl}${maxPacketBytes ? `, max_packet_bytes ${maxPacketBytes}` : ''}`);
  if (relayed) {
    const frontDir = phpNode('php-front', frontUrl, frontPort, { name: 'GatewayNode', url: nodeUrl });
    await waitFor('the front PHP node answering /health', 20, () => health(frontUrl));
    // Each registers at the other, as `php index.php initialize` does on a host.
    for (const dir of [nodeDir, frontDir]) {
      const done = spawnSync(phpBinary, [path.join(dir, 'src', 'index.php'), 'initialize'], { cwd: dir, encoding: 'utf8' });
      if (done.status !== 0) throw new Error(`php index.php initialize in ${dir}: ${done.stderr || done.stdout}`);
    }
    console.log(`front PHP node: ${frontUrl}, relaying through ${nodeUrl}${maxPacketBytes ? `, max_packet_bytes ${maxPacketBytes}` : ''}`);
  }

  const rnsdDir = path.join(work, 'rnsd');
  mkdirSync(path.join(rnsdDir, 'interfaces'), { recursive: true });
  const source = path.join(post, 'python', 'RNS', 'Interfaces', 'PostInterface.py');
  copyFileSync(source, path.join(rnsdDir, 'interfaces', 'PostInterface.py'));
  writeFileSync(
    path.join(rnsdDir, 'config'),
    ['[reticulum]', '  enable_transport = True', '  share_instance = No', '[logging]', '  loglevel = 4', '[interfaces]', '  [[Stock Port]]', '    type = TCPServerInterface', '    enabled = yes', '    listen_ip = 127.0.0.1', `    listen_port = ${tcpPort}`, '  [[PHP Node]]', '    type = PostInterface', '    enabled = yes', `    node_url = ${nodeUrl}`, '    mode = gateway', ''].join('\n'),
  );
  start('rnsd', path.join(venv, 'bin', 'rnsd'), ['--config', rnsdDir]);
  // Relayed, the front node is already one of the node's online interfaces.
  await waitFor("rnsd's PostInterface registering at the node", 30, async () => {
    const h = await health(nodeUrl);
    return h && h.php_interface_registry.summary.online >= (relayed ? 2 : 1);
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

  let rfed = null;
  if (process.env.E2E_RFED !== '0') {
    rfed = await startRfed(tcpPort);
    activeRfed = rfed;
    console.log(`RFed node: identity ${rfed.status.identity}, status ${JSON.stringify(rfed.status.destinations)}`);
  }

  const info = { nodeUrl, clientNodeUrl: frontUrl ?? nodeUrl, maxPacketBytes, peer: { destination: ready.destination, identity: ready.identity }, propagationNode: nodeAnnounce.destination, rfed: rfed ? rfed.status : null };
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    peer.command({ cmd: 'quit' });
    server.close();
    await stopAll();
    removeRfed(rfed);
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

let activeRfed = null;

main().catch(async (error) => {
  console.error(`\nFAILED: ${error.message}\nlogs: ${work}`);
  await stopAll();
  removeRfed(activeRfed);
  process.exit(1);
});
