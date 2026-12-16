// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// When the web client announces (LXMF_BEHAVIOUR.md §4.1): what makes an
// announce due, the limit, and whole days of it against a model of a
// transport node of RNS 1.6.2, on virtual time.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity, bytes } from '../lib/reticulum/index.js';
import { PacketType, decodePacket, packetHash } from '../lib/reticulum/packet.js';
import { AnnounceRecord } from '../lib/lxmf/announce_record.js';
import { memoryStore } from '../lib/lxmf/client.js';
import { Medium, T0, addClient } from './helpers.js';

const MINUTE = 60;
const HOUR = 3600;
const DAY = 24 * HOUR;
const hex = bytes.toHex;
const unhex = bytes.fromHex;

// Bob, whose lxmf.delivery has a known network stamp: announce_stamp in
// Reticulum-post's js/vectors/stamp_vectors.json.
const BOB = 'c8d3753ff875808a925eeeaa3102449191da02ef1968fb34a4272a8196b39c508f8c61ebb4678bc5a7dafce180ab1294c881c4890de2fa2f6879ecba2228ba18';
const STAMP = '430c458d7e9a0000000000271e09';

/**
 * What a transport node of RNS 1.6.2 does with the announces of one
 * destination, as §4.1 describes it. `forgets` is how long after the last
 * one it took its count starts again: an hour, or some minutes more.
 */
class Node162 {
  constructor(forgets = HOUR) {
    this.forgets = forgets;
    this.took = [];
    this.refused = 0;
    this.inRow = 0;
  }

  hears({ at, stamped }) {
    if (!stamped) return; // dropped before it counts
    const follows = this.took.length > 0 && at - this.took.at(-1) < this.forgets;
    if (follows && this.inRow === 6) {
      this.refused++;
      return;
    }
    this.inRow = follows ? this.inRow + 1 : 1;
    this.took.push(at);
  }
}

/** A medium that notes each announce sent: when (seconds from T0), whether it carries Bob's stamp, and its bytes. */
function listening() {
  const medium = new Medium();
  medium.announces = [];
  medium.drop = (side, raw) => {
    if (decodePacket(raw).packetType === PacketType.ANNOUNCE) medium.announces.push({ at: medium.clock.now() - T0, stamped: hex(raw).includes(STAMP), raw });
    return false;
  };
  return medium;
}

/** Bob's page as it loads: a client on what `store` kept, which looks when `register()` says its exchange has registered, and while that is up. */
async function load(medium, store = memoryStore(), { stamped = true } = {}) {
  const side = await addClient(medium, 'bob', { identity: await Identity.fromPrivateKey(unhex(BOB)), store });
  const iface = side.endpoint.interface;
  if (stamped) side.client.delivery.useStamp(unhex(STAMP));
  side.client.announceWith(iface);
  return {
    ...side,
    iface,
    async register(interfaceId) {
      iface.interfaceId = interfaceId;
      iface.emit('registered');
      await medium.settle();
    },
    close: () => iface.emit('down'),
  };
}

const announce = (changes) => ({ destination: 'bob', interfaceId: 'one', appData: '93c0c090', stamped: true, ...changes });

async function emptyRecord(store = memoryStore()) {
  const record = new AnnounceRecord(store, 'record');
  await record.load();
  return record;
}

/** `next` goes out at `now`, and the PHP node takes it. */
async function taken(record, next, now) {
  const { interfaceId } = next;
  await record.went(next, now);
  await record.carried(next, interfaceId);
}

test('an announce is due for each of the five reasons, and for no other (§4.1)', async () => {
  const record = await emptyRecord();
  const why = async (changes, at) => (await record.look(announce(changes), T0 + at)).why;
  assert.equal(await why({}, 0), 'the first of this address');
  await taken(record, announce({ stamped: false }), T0);
  assert.equal(await why({ stamped: false }, 65 * MINUTE - 1), null);
  assert.equal(await why({ destination: 'alice' }, 1), 'the first of this address');
  assert.equal(await why({ stamped: false, interfaceId: 'two' }, 1), 'none on this interface id');
  assert.equal(await why({ stamped: false, appData: '93c405416c696365c090' }, 1), 'new app data');
  assert.equal(await why({}, 1), 'the first with a network stamp');
  assert.equal(await why({ stamped: false }, 65 * MINUTE), '65 minutes after the last');
  await taken(record, announce(), T0 + 1);
  assert.equal(await why({}, 2), null, 'the stamp is a reason once');
});

test('an announce still on its way is due again for every reason but its interface id (§4.1)', async () => {
  const record = await emptyRecord();
  const sent = announce({ stamped: false });
  await record.went(sent, T0);
  const why = async (changes, at) => (await record.look(announce({ stamped: false, ...changes }), T0 + at)).why;
  assert.equal(await why({}, 1), null);
  assert.equal(await why({ interfaceId: 'two' }, 1), null, 'the exchange that carries it may be on that one');
  assert.equal(await why({ appData: '93c405416c696365c090' }, 1), 'new app data');
  assert.equal(await why({ stamped: true }, 1), 'the first with a network stamp');
  assert.equal(await why({}, 65 * MINUTE), '65 minutes after the last');
  await record.carried(sent, 'two');
  assert.equal(await why({ interfaceId: 'two' }, 2), null);
  assert.equal(await why({}, 2), 'none on this interface id');
});

test('six announces with a stamp go in a row; the next waits until 65 minutes after the last, whatever makes it due (§4.1)', async () => {
  const record = await emptyRecord();
  const six = async (from) => {
    for (let i = 0; i < 6; i++) {
      const next = announce({ interfaceId: `${from} ${i}` });
      const { why, wait } = await record.look(next, from + i * 64 * MINUTE);
      assert.ok(why);
      assert.equal(wait, 0, `announce ${i + 1}`);
      await taken(record, next, from + i * 64 * MINUTE);
    }
    return from + 5 * 64 * MINUTE;
  };
  const last = await six(T0);
  for (const changes of [{}, { interfaceId: 'another' }, { appData: '93c405416c696365c090' }]) {
    assert.equal((await record.look(announce(changes), last + 1)).wait, 65 * MINUTE - 1);
    assert.equal((await record.look(announce(changes), last + 65 * MINUTE - 1)).wait, 1);
    assert.equal((await record.look(announce(changes), last + 65 * MINUTE)).wait, 0);
  }
  assert.equal((await record.look(announce({ destination: 'alice' }), last + 1)).wait, 0, 'another address has a count of its own');
  await six(last + 65 * MINUTE); // the count starts again
});

test('an announce without a stamp neither counts nor waits (§4.1)', async () => {
  const record = await emptyRecord();
  const goes = async (changes, at) => {
    const next = announce(changes);
    const { wait } = await record.look(next, T0 + at);
    if (wait === 0) await record.went(next, T0 + at);
    return wait === 0;
  };
  for (let i = 0; i < 10; i++) assert.equal(await goes({ stamped: false }, i), true);
  for (let i = 10; i < 16; i++) assert.equal(await goes({}, i), true, 'the ten before it were not counted');
  assert.equal(await goes({}, 16), false);
  assert.equal(await goes({ stamped: false }, 17), true, 'it does not wait');
  // Nor does it move the time the others wait for.
  assert.equal((await record.look(announce(), T0 + 18)).wait, 65 * MINUTE - 3);
});

test('a time later than the clock\'s is taken as now, for good (§4.1)', async () => {
  const store = memoryStore();
  let record = await emptyRecord(store);
  for (let i = 0; i < 6; i++) await taken(record, announce(), T0 + DAY + i);
  // The clock is set back a day, and the page is loaded again and again.
  for (const at of [0, 20, 40, 60]) {
    record = await emptyRecord(store);
    const { why, wait } = await record.look(announce(), T0 + at * MINUTE);
    assert.equal(why, null);
    assert.equal(wait, (65 - at) * MINUTE);
  }
  assert.deepEqual(await record.look(announce(), T0 + 65 * MINUTE), { why: '65 minutes after the last', wait: 0 });
});

test('a page loaded again ten times in an hour on the same interface id announces once (§4.1)', async () => {
  const medium = listening();
  const store = memoryStore();
  for (let i = 0; i < 10; i++) {
    const page = await load(medium, store);
    await page.register('one');
    await medium.advance(6 * MINUTE);
    page.close();
  }
  assert.deepEqual(medium.announces.map((a) => a.at), [0]);
});

test('ten registrations in an hour, each with a new interface id, make six announces, and one more 65 minutes after the last (§4.1)', async () => {
  const medium = listening();
  const store = memoryStore();
  let page;
  for (let i = 0; i < 10; i++) {
    page?.close();
    page = await load(medium, store); // the count goes through a reload
    await page.register(`id ${i}`);
    await medium.advance(6 * MINUTE);
  }
  const six = [0, 6, 12, 18, 24, 30];
  assert.deepEqual(medium.announces.map((a) => a.at / MINUTE), six);
  assert.ok(page.log.lines.some((l) => /^an announce is due \(none on this interface id\) and waits \d+ min: 6 went out in a row$/.test(l.message)));
  await medium.advance(60 * MINUTE);
  // It looks every 5 minutes from its registration, at 54: the first look past 95 is at 99.
  assert.deepEqual(medium.announces.map((a) => a.at / MINUTE), [...six, 99]);
});

test('a new name goes out at the next look (§4.1)', async () => {
  const medium = listening();
  const page = await load(medium);
  await page.register('one');
  await medium.advance(MINUTE);
  page.client.displayName = 'Bob';
  await medium.advance(10 * MINUTE);
  assert.deepEqual(medium.announces.map((a) => a.at / MINUTE), [0, 5]);
  assert.ok(hex(medium.announces[1].raw).includes(hex(bytes.utf8('Bob'))));
});

/** What `page`'s interface reports of the medium's announce `i`: 'carried' or 'lost'. */
async function report(medium, page, what, i) {
  const hashes = [hex(await packetHash(medium.announces[i].raw))];
  if (what === 'carried') page.sink.carried(hashes);
  else page.sink.lost({ hashes, abandoned: i % 2 === 1 });
  await medium.settle();
}

test('a page closed before it hears that the PHP node took its announce makes another when it is loaded again, and both count (§4.1)', async () => {
  const medium = listening();
  const store = memoryStore();
  const loadAndLook = async () => {
    const page = await load(medium, store);
    await page.register('one');
    page.close();
    const { interfaceId, inRow } = await store.get('lxmf.announce_record');
    return [medium.announces.length, interfaceId, inRow];
  };
  medium.silent = true;
  assert.deepEqual(await loadAndLook(), [1, null, 1]);
  medium.silent = false;
  assert.deepEqual(await loadAndLook(), [2, 'one', 2]);
  assert.deepEqual(await loadAndLook(), [2, 'one', 2]);
});

test('a look while an announce is on its way makes no other, also when the exchange registers meanwhile; the id recorded is of the exchange that carried it (§4.1)', async () => {
  const medium = listening();
  medium.silent = true;
  const page = await load(medium);
  page.iface.interfaceId = null;
  await page.client.announce(); // it waits for the exchange to register
  await page.register('one');
  await medium.advance(30 * MINUTE);
  assert.equal(medium.announces.length, 1);
  await report(medium, page, 'carried', 0);
  assert.equal(page.client.announced.last.interfaceId, 'one');
  await medium.advance(30 * MINUTE);
  assert.equal(medium.announces.length, 1);
});

test('the report on an announce that another has followed changes nothing; the later one\'s counts (§4.1)', async () => {
  for (const first of ['carried', 'lost']) {
    const medium = listening();
    medium.silent = true;
    const store = memoryStore();
    const page = await load(medium, store);
    await page.register('one');
    page.client.displayName = 'Bob';
    await medium.advance(5 * MINUTE);
    await report(medium, page, first, 0);
    await medium.advance(5 * MINUTE);
    assert.equal(medium.announces.length, 2);
    assert.equal((await store.get('lxmf.announce_record')).interfaceId, null, 'the node may not have the new name');
    await report(medium, page, 'carried', 1);
    assert.equal((await store.get('lxmf.announce_record')).interfaceId, 'one');
  }
});

test('an announce reported lost is made again at the next look, and stays in the count (§4.1)', async () => {
  const medium = listening();
  medium.silent = true;
  const page = await load(medium);
  const lose = (i) => report(medium, page, 'lost', i);
  await page.register('one');
  for (let i = 0; i < 6; i++) {
    await lose(i);
    await medium.advance(5 * MINUTE);
  }
  await medium.advance(60 * MINUTE);
  assert.deepEqual(medium.announces.map((a) => a.at / MINUTE), [0, 5, 10, 15, 20, 25, 90], 'the last one 65 minutes after the sixth');
  // The loss of one that another has followed changes nothing: the node has the later one.
  page.client.displayName = 'Bob';
  await medium.advance(5 * MINUTE);
  assert.equal(medium.announces.length, 8);
  await report(medium, page, 'carried', 7);
  await lose(6);
  await medium.advance(10 * MINUTE);
  assert.equal(medium.announces.length, 8);
});

test('two looks at once make one announce, also when the stamp is made between the look and the announce (§4.1)', async () => {
  const medium = listening();
  const page = await load(medium, memoryStore(), { stamped: false });
  const look = () => page.client.announceIfDue(page.iface);
  // The endpoint is busy when the first look hands it the announce.
  let free;
  page.endpoint.run(() => new Promise((resolve) => (free = resolve)));
  const looks = [look()];
  await new Promise((resolve) => setImmediate(resolve));
  page.client.delivery.useStamp(unhex(STAMP));
  looks.push(look(), look());
  free();
  const sent = await Promise.all(looks);
  assert.deepEqual(sent.map((raw) => raw !== null), [true, false, false]);
  assert.deepEqual(medium.announces.map((a) => a.stamped), [true]);
  assert.equal(page.client.announced.last.inRow, 1);
});

test('announce() goes out due or not, and counts; one the interface refuses does not; none is made before the exchange has an id (§4.1)', async () => {
  const medium = listening();
  const page = await load(medium);
  page.iface.interfaceId = null;
  assert.equal(await page.client.announceIfDue(page.iface), null);
  page.iface.interfaceId = 'one';
  const { send } = page.iface;
  page.iface.send = () => {
    throw new Error('down');
  };
  await assert.rejects(page.client.announce(), { code: 'no-interface' });
  await assert.rejects(page.client.announceIfDue(page.iface), { code: 'no-interface' });
  page.iface.send = send;
  assert.ok(await page.client.announceIfDue(page.iface));
  for (let i = 0; i < 6; i++) await page.client.announce();
  assert.equal(medium.announces.length, 7);
  page.iface.interfaceId = 'two';
  assert.equal(await page.client.announceIfDue(page.iface), null);
});

test('a page open for a day: a 1.6.2 node refuses none of its announces, and never goes 105 minutes without one (§4.1)', async () => {
  const medium = listening();
  const page = await load(medium);
  await page.register('one');
  await medium.advance(DAY);
  assert.deepEqual(medium.announces.map((a) => a.at / MINUTE), Array.from({ length: 23 }, (_, i) => 65 * i));
  for (const forgets of [HOUR, 65 * MINUTE]) {
    const node = new Node162(forgets);
    for (const a of medium.announces) node.hears(a);
    assert.equal(node.refused, 0);
    assert.equal(node.took.length, 23);
  }
  // The model does refuse: a page that announced at every look would get 6 in 85 minutes through.
  const node = new Node162();
  for (let at = 0; at < DAY; at += 5 * MINUTE) node.hears({ at, stamped: true });
  assert.deepEqual(node.took.slice(0, 8).map((at) => at / MINUTE), [0, 5, 10, 15, 20, 25, 85, 90]);
  assert.ok(node.refused > 100);
});

test('twenty days of reloads, new interface ids, new names, lost announces and pages closed too soon: a 1.6.2 node refuses nothing (§4.1)', async () => {
  // A small generator with a fixed seed, so that each run is the same.
  let seed = 1;
  const chance = (p) => (seed = (seed * 48271) % 2147483647) / 2147483647 < p;
  for (const forgets of [HOUR, 65 * MINUTE]) {
    const node = new Node162(forgets);
    const store = memoryStore();
    let record = await emptyRecord(store);
    let id = 0;
    let name = 0;
    let waited = 0;
    for (let at = 0; at < 20 * DAY; at += 5 * MINUTE) {
      if (chance(0.1)) record = await emptyRecord(store);
      if (chance(0.15)) id++;
      if (chance(0.05)) name++;
      const next = announce({ interfaceId: `id ${id}`, appData: `name ${name}`, stamped: at > HOUR });
      const { why, wait } = await record.look(next, T0 + at);
      if (why && wait > 0) waited++;
      if (!why || wait > 0) continue;
      const { interfaceId } = next;
      await record.went(next, T0 + at);
      const lost = chance(0.1);
      if (!lost || chance(0.5)) node.hears({ at, stamped: next.stamped }); // a lost one may have reached it
      if (lost) record.lost(next);
      else if (chance(0.9)) await record.carried(next, interfaceId);
      else record = await emptyRecord(store); // closed before it heard
    }
    assert.equal(node.refused, 0);
    assert.ok(node.took.length > 400, `${node.took.length} taken`);
    assert.ok(waited > 100, `${waited} looks found the limit`);
  }
});
