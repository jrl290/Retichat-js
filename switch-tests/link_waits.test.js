// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// What a request's wait hears (lib/reticulum link.js, requests.js): every
// packet that arrives on its link while it waits is noted, and a request
// that times out says what came meanwhile, so a failure says where its
// response stopped (the /channel/pull timeouts on selectiv, 2026-11-30). A
// response, or a Resource advertisement, for a request no longer waiting is
// dropped and said, with what became of that request; each advertisement
// that arrives while a request waits is said with what became of it.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity } from '../lib/reticulum/index.js';
import { Medium } from '../lxmf-tests/helpers.js';

// A node that serves `path` on links to its destination, and a client with a
// link to it. `answer(request)` is the handler: a value, undefined for none,
// or a promise.
async function linked(answer) {
  const medium = new Medium();
  medium.silent = true; // the tests say what the interface reports
  const node = medium.add('node');
  const client = medium.add('client');
  const destination = await node.endpoint.addDestination(await Identity.create(), 'rfed.node', { acceptLinks: true });
  let nodeLink = null;
  destination.on('link', (l) => (nodeLink = l));
  await destination.handle('/channel/pull', (request) => answer(request, medium));
  await client.endpoint.remember({ publicKey: destination.identity.publicKey, name: 'rfed.node' });
  const link = client.endpoint.openLink(destination.hash);
  await medium.advance(1);
  assert.equal(link.isUp, true, 'the link is up');
  return { medium, node, client, link, nodeLink: () => nodeLink };
}

const warnings = (side, pattern) => side.log.lines.filter((l) => l.level === 'warn' && pattern.test(l.message)).map((l) => l.message);
const later = (medium, seconds, value) => new Promise((resolve) => medium.clock.after(seconds, () => resolve(value)));

test('a request that times out says what arrived on its link while it waited: nothing, or each kind with its size and count', async () => {
  const quiet = await linked(() => undefined);
  const request = quiet.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await quiet.medium.advance(6);
  // Nothing but the link's own keepalives, if one falls in the wait.
  await assert.rejects(request.response, (e) => e.code === 'timeout' && e.message === 'no response to /channel/pull within 5.00 s'
    && /^it went as a packet of \d+ bytes, which its interface never said its node took; on the link meanwhile: (nothing|\d+ packets?: a keepalive \(\d+ B\)( ×\d+)?); \d+ other packets? reached this endpoint meanwhile$/.test(e.waitSaid));
  // And said beside the failure, where a console shows it.
  assert.equal(warnings(quiet.client, new RegExp(`^the request for /channel/pull on link ${quiet.link.idHex} got no response within 5\\.00 s: it went as a packet`)).length, 1);

  const chatty = await linked(() => undefined);
  const waiting = chatty.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await chatty.medium.advance(1);
  // The node sends two data packets on the link while the request waits.
  await chatty.nodeLink().send(new Uint8Array(40));
  await chatty.nodeLink().send(new Uint8Array(40));
  await chatty.medium.advance(5);
  await assert.rejects(waiting.response, (e) => e.code === 'timeout' && /on the link meanwhile: \d+ packets: (a keepalive \(\d+ B\)( ×\d+)?, )?a data packet \(\d+ B\) ×2(, a keepalive \(\d+ B\)( ×\d+)?)?; \d+ other packets? reached this endpoint meanwhile$/.test(e.waitSaid));
});

test('a request packet its interface says was taken says so when it times out', async () => {
  const quiet = await linked(() => undefined);
  const request = quiet.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await quiet.medium.advance(0.5);
  // As a PostInterface does once its node took the packet.
  quiet.client.endpoint.carried([request.packetHash ? Buffer.from(request.packetHash).toString('hex') : '']);
  await quiet.medium.advance(6);
  await assert.rejects(request.response, (e) => e.code === 'timeout' && /^it went as a packet of \d+ bytes, which its interface said its node took 0\.\d s after it went;/.test(e.waitSaid));
});

test('a late response is dropped and said: which request it answers, and that it timed out how long before', async () => {
  const late = await linked((request, medium) => later(medium, 8, ['a page']));
  const request = late.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await late.medium.advance(10);
  await assert.rejects(request.response, { code: 'timeout' });
  const said = warnings(late.client, /^a response of \d+ bytes on link/);
  assert.equal(said.length, 1, JSON.stringify(late.client.log.lines.map((l) => l.message)));
  assert.match(said[0], new RegExp(`answers the request ${request.idHex} for /channel/pull, which failed \\(timeout\\) \\d+\\.\\d s before, and was dropped$`));
});

test('a Resource advertisement while a request waits is said with what became of it: taken as its response, or, late, ignored and why', async () => {
  // A response too large for one packet comes as a Resource.
  const big = new Uint8Array(3000).fill(7);
  const taken = await linked(() => big);
  const request = taken.link.request('/channel/pull', new Uint8Array(16), { timeout: 30 });
  await taken.medium.advance(20);
  const { data } = await request.response;
  assert.equal(data.length, 3000);
  const said = taken.client.log.lines.filter((l) => /^a Resource advertisement on link/.test(l.message)).map((l) => l.message);
  assert.equal(said.length, 1, JSON.stringify(said));
  assert.match(said[0], /: \d+ bytes in 1 segment\(s\), flags encrypted, (compressed, )?response, for the request [0-9a-f]{32}: taken, as the response to the request for \/channel\/pull \(a request waits \(\/channel\/pull\)\)$/);

  const late = await linked((r, medium) => later(medium, 8, big));
  const timedOut = late.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await late.medium.advance(30);
  await assert.rejects(timedOut.response, { code: 'timeout' });
  // Said once, though the node advertises it again while nothing takes it.
  const ignored = warnings(late.client, /^a Resource advertisement on link/);
  assert.equal(ignored.length, 1, JSON.stringify(late.client.log.lines.map((l) => l.message)));
  assert.match(ignored[0], new RegExp(`for the request ${timedOut.idHex}: it answers the request ${timedOut.idHex} for /channel/pull, which failed \\(timeout\\) \\d+\\.\\d s before: ignored$`));
});
