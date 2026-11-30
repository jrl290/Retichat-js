// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The LXMF end-to-end scenario: the web client's LXMF code, through a PHP
// node and a stock rnsd 1.5.2 with PostInterface, against a stock LXMF
// 1.1.1 peer (peer.py) and a stock lxmd propagation node. The same module
// runs under Node (run.js) and in a real browser page (page.html). `peer` is
// the peer's control: `command(obj)` and `next(event, { where, seconds })`.

import { Endpoint, Identity, bytes } from '../../lib/reticulum/index.js';
import { sha256 } from '../../lib/reticulum/crypto.js';
import { PostInterface } from '../../lib/post/post_interface.js';
import { LxmfClient, deliveryAppData, memoryStore } from '../../lib/lxmf/index.js';
import { Field } from '../../lib/lxmf/fields.js';

const STEP_SECONDS = 60; // a bound that turns a step that never ends into a failure, never a pass
const hex = bytes.toHex;
const utf8 = bytes.utf8;
const text = (b) => new TextDecoder().decode(b);

function within(promise, what, seconds = STEP_SECONDS) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${what}: nothing within ${seconds} s`)), seconds * 1000);
    }),
  ]).finally(() => clearTimeout(timer));
}

function next(emitter, event, where = () => true) {
  return new Promise((resolve) => {
    const off = emitter.on(event, (value) => {
      if (where(value)) {
        off();
        resolve(value);
      }
    });
  });
}

export async function runScenario({ url, peer, say = (line) => console.log(line) }) {
  const results = [];
  const pass = (name, detail = '') => {
    results.push({ name, ok: true, detail });
    say(`PASS ${name}${detail ? ` (${detail})` : ''}`);
  };
  const expect = (condition, name, detail = '') => {
    if (!condition) {
      results.push({ name, ok: false, detail });
      say(`FAIL ${name}${detail ? ` (${detail})` : ''}`);
      throw new Error(`${name} failed${detail ? `: ${detail}` : ''}`);
    }
    pass(name, detail);
  };
  // A finding: an outcome outside the web client's code, recorded with its
  // evidence; the run goes on, and the report names it.
  const finding = (name, detail) => {
    results.push({ name, ok: false, finding: true, detail });
    say(`FINDING ${name} (${detail})`);
  };
  const lines = [];
  const log = (level, message) => {
    lines.push({ level, message });
    if (level === 'error' || level === 'warn') say(`  [${level}] ${message}`);
  };

  const ready = await peer.next('ready', { seconds: 60 });
  const peerAddress = ready.destination;
  const nodeAnnounce = await peer.next('node_announce', { seconds: 90 });
  const nodeAddress = nodeAnnounce.destination;
  await peer.command({ cmd: 'announce' });
  await peer.next('announced');

  // The web client: a signed registration, its lxmf.delivery with ratchets, its announce.
  const identity = await Identity.create();
  const endpoint = new Endpoint({ log });
  const iface = new PostInterface({ url, identity, log });
  endpoint.attach(iface);
  const lxmf = new LxmfClient({ endpoint, identity, store: memoryStore(), displayName: 'Browser' });
  await lxmf.start();
  lxmf.announceWith(iface);
  const up = next(iface, 'up');
  iface.start();
  await within(up, 'the registration and the first exchange');
  const heard = await peer.next('delivery_announce', { where: (e) => e.destination === lxmf.addressHex });
  expect(heard.app_data === hex(deliveryAppData('Browser')), "the stock peer heard the web client's announce: [name, nil, []]", heard.app_data);

  // Learning the peer's key and the node's costs, by path requests.
  const peerKnown = next(endpoint, 'announce', (a) => hex(a.destinationHash) === peerAddress);
  await endpoint.requestPath(bytes.fromHex(peerAddress));
  await within(peerKnown, "the answer to a path request for the peer's address");
  await lxmf.setPropagationNode(bytes.fromHex(nodeAddress));
  const nodeCosts = next(lxmf, 'node');
  await endpoint.requestPath(bytes.fromHex(nodeAddress));
  const costs = await within(nodeCosts, "the node's announce");
  pass("the propagation node's announce read", `stamp cost ${costs.stampCost}, flexibility ${costs.flexibility}`);
  const to = bytes.fromHex(peerAddress);
  // A wait for a message ends on the 'message' event itself. It used to poll
  // with a chain of short timers, which a hidden browser tab slows to about
  // one a minute, so a message that had come could go unseen past the bound.
  const received = [];
  const waiting = new Set();
  lxmf.on('message', (m) => {
    received.push(m);
    for (const w of [...waiting]) if (w.where(m)) waiting.delete(w), w.resolve(m);
  });
  const browserGets = (where, what) => {
    const w = { where };
    return within(
      new Promise((resolve) => {
        w.resolve = resolve;
        const found = received.find(where);
        if (found) return resolve(found);
        waiting.add(w);
      }),
      what,
    ).finally(() => waiting.delete(w));
  };

  // 1. Opportunistic, each way, including the largest: 295 bytes of content, 391 of plaintext.
  for (const [label, content, notify] of [['a short message', 'Hello from the browser', true], ['the largest opportunistic message', 'z'.repeat(295), false]]) {
    const message = await lxmf.compose({ to, content, notify });
    const outgoing = lxmf.send(message, { method: 'opportunistic' });
    await within(outgoing.delivered, `the proof of ${label} to the peer`);
    const got = await peer.next('message', { where: (e) => e.hash === message.hashHex });
    expect(got.length === content.length && got.signature_validated, `browser to stock, opportunistically: ${label}`, `${message.withoutDestination.length} bytes of plaintext, proved`);
  }
  for (const [tag, content] of [['opp-short', 'Hello from the stock peer'], ['opp-271', 'v'.repeat(271)], ['opp-largest', 'y'.repeat(295)]]) {
    await peer.command({ cmd: 'send', to: lxmf.addressHex, text: content, method: 'opportunistic', tag });
    const outcome = await Promise.race([
      browserGets((x) => text(x.message.content) === content, `the stock peer's ${tag}`).then((m) => ({ m })),
      peer.next('failed', { where: (e) => e.tag === tag, seconds: STEP_SECONDS }).then((e) => ({ failed: e })),
    ]);
    if (outcome.failed) {
      finding(`stock to browser, opportunistically: ${tag}`, `the stock sender gave up (state ${outcome.failed.state}); see the runner's note on the gateway's refusals`);
      continue;
    }
    await peer.next('delivered', { where: (e) => e.tag === tag });
    expect(outcome.m.method === 'opportunistic' && outcome.m.validity === 'validated', `stock to browser, opportunistically: ${tag}`, `${outcome.m.message.withoutDestination.length} bytes of plaintext, proved by the browser`);
  }

  // 2. Directly, each way, as a link packet and as a Resource.
  for (const [label, size] of [['a link packet', 300], ['a Resource', 3000]]) {
    const message = await lxmf.compose({ to, content: 'x'.repeat(size), notify: false });
    const outgoing = lxmf.send(message, { method: 'direct' });
    await within(outgoing.delivered, `the proof of ${label} to the peer`);
    const got = await peer.next('message', { where: (e) => e.hash === message.hashHex });
    expect(got.length === size, `browser to stock, directly as ${label}`, `${message.packed.length} bytes packed`);
  }
  for (const [tag, size] of [['direct-packet', 300], ['direct-resource', 3000]]) {
    await peer.command({ cmd: 'send', to: lxmf.addressHex, text: 'w', repeat: size, method: 'direct', tag });
    const m = await browserGets((x) => x.message.content.length === size && x.method === 'direct', `the stock peer's ${tag}`);
    await peer.next('delivered', { where: (e) => e.tag === tag });
    expect(m.validity === 'validated', `stock to browser, directly: ${tag}`, 'proved by the browser');
  }

  // 3. A long compressible message from the stock sender comes uncompressed, because of the announce's [].
  const long = 'abcdefgh'.repeat(4000);
  await peer.command({ cmd: 'send', to: lxmf.addressHex, text: long, method: 'direct', tag: 'long' });
  const longGot = await browserGets((x) => x.message.content.length === long.length, "the stock peer's long message");
  await peer.next('delivered', { where: (e) => e.tag === 'long' });
  const refusals = lines.filter((l) => /was refused/.test(l.message));
  expect(hex(await sha256(longGot.message.content)) === hex(await sha256(utf8(long))) && refusals.length === 0, 'a long compressible message from stock LXMF reaches the browser uncompressed', `${long.length} bytes, no compressed Resource refused`);

  // 4. Fields and a ticket, each way.
  await peer.command({ cmd: 'send', to: lxmf.addressHex, text: 'with fields and a ticket', method: 'direct', fields: 'attachment_and_image', include_ticket: true, tag: 'fields' });
  const withFields = await browserGets((x) => text(x.message.content) === 'with fields and a ticket', "the stock peer's message with fields");
  const attachments = withFields.message.fields.get(Field.FILE_ATTACHMENTS);
  const image = withFields.message.fields.get(Field.IMAGE);
  expect(attachments && attachments[0][0] === 'peer-notes.txt' && text(attachments[0][1]) === 'attachment from the stock peer' && image && image[0] === 'webp', 'fields from stock LXMF: an attachment and an image');
  const ticket = lxmf.ticketFor(to);
  expect(ticket !== null && ticket.ticket.length === 16 && ticket.expires > Date.now() / 1000, "the stock peer's ticket is remembered", ticket ? `expires in ${Math.round((ticket.expires - Date.now() / 1000) / 86400)} days` : 'none');
  const mine = await lxmf.compose({ to, content: 'with an attachment', fields: new Map([[Field.FILE_ATTACHMENTS, [['browser.txt', utf8('from the browser')]]]]) });
  await within(lxmf.send(mine, { method: 'direct' }).delivered, 'the proof of the message with fields');
  const theirs = await peer.next('message', { where: (e) => e.hash === mine.hashHex });
  const peerFields = theirs.fields;
  expect(peerFields['5'] && peerFields['5'][0][0] === 'browser.txt' && typeof peerFields['12'] === 'string', 'fields to stock LXMF: an attachment, and the delivery-notification ticket', JSON.stringify(peerFields).slice(0, 80));

  // 5. Through the propagation node: an upload, and a download in the web client's /get form.
  const up1 = await lxmf.compose({ to, content: 'through the node, from the browser', notify: false });
  const uploaded = lxmf.send(up1, { method: 'propagated' });
  await within(new Promise((resolve, reject) => {
    uploaded.once('sent', resolve);
    uploaded.once('failed', reject);
  }), 'the upload to the node');
  pass('an upload to the stock lxmd, stamped at its cost less its flexibility', `transient id ${hex(uploaded.transientId).slice(0, 12)}…`);
  await peer.command({ cmd: 'set_node', destination: nodeAddress });
  await peer.next('node_set');
  await peer.command({ cmd: 'sync' });
  const viaNode = await peer.next('message', { where: (e) => e.hash === up1.hashHex, seconds: 90 });
  expect(viaNode.signature_validated, 'the stock peer fetched it from the node');
  await peer.command({ cmd: 'send', to: lxmf.addressHex, text: 'through the node, from the stock peer', method: 'propagated', tag: 'propagated' });
  await peer.next('sending', { where: (e) => e.tag === 'propagated' });
  let fetched = null;
  for (let tries = 0; tries < 30 && !fetched; tries++) {
    const result = await lxmf.fetch();
    if (result.downloaded > 0) fetched = result;
    else await new Promise((r) => setTimeout(r, 1000)); // the peer's upload may still be on its way
  }
  const viaGet = received.find((x) => text(x.message.content) === 'through the node, from the stock peer');
  expect(fetched && viaGet && viaGet.method === 'propagated', "a download in the web client's /get form", fetched ? `listed ${fetched.listed}, downloaded ${fetched.downloaded}, purged ${fetched.purged}` : 'nothing');
  const again = await lxmf.fetch();
  expect(again.listed === 0, 'the purge emptied the node', `listed ${again.listed}`);

  await iface.disconnect();
  const violations = lines.filter((l) => l.message.startsWith('DESIGN_PRINCIPLES §1'));
  say(`${violations.length} DESIGN_PRINCIPLES §1 line(s) logged`);
  return { results, violations: violations.map((v) => v.message) };
}

/** Runs the scenario and always stops the web client's interface, so nothing keeps the process alive. */
export async function runScenarioOnce(options) {
  let iface = null;
  const original = PostInterface.prototype.start;
  PostInterface.prototype.start = function start(...args) {
    iface = this;
    return original.apply(this, args);
  };
  try {
    return await runScenario(options);
  } finally {
    PostInterface.prototype.start = original;
    if (iface) iface.disconnect();
  }
}
