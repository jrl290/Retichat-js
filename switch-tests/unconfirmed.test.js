// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// LXMF_BEHAVIOUR.md §11.1, "Unconfirmed" (James, 2026-11-30): what the next
// session makes of a send a stopped session left on its way
// (lib/unconfirmed.js). One that had gone out with no answer is
// unconfirmed and never sent again by itself; one that had not gone out
// carries on; a Group post's members are each decided.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { UNCONFIRMED, channelPostAtOpen, directMessageAtOpen, groupPostAtOpen, groupPostStatus, unconfirmedMembers, unconfirmedText } from '../lib/unconfirmed.js';

test('a direct message that had gone out is unconfirmed; one that had not carries on as the same message; anything else is left', () => {
  assert.deepEqual(directMessageAtOpen({ dir: 'out', status: 'sending', wentOut: true }), { status: UNCONFIRMED, waitFor: null, stamping: false });
  // Never handed to the network: it carries on, as the same message (resumed).
  assert.deepEqual(directMessageAtOpen({ dir: 'out', status: 'sending', wentOut: false }), { status: 'queued', waitFor: 'init', stamping: false, resumed: true });
  // Its stamp was being made: it had not gone.
  assert.deepEqual(directMessageAtOpen({ dir: 'out', status: 'sending', stamping: true }), { status: 'queued', waitFor: 'init', stamping: false, resumed: true });
  // Kept before the marks (an earlier version): it may have gone out, so it is unconfirmed.
  assert.deepEqual(directMessageAtOpen({ dir: 'out', status: 'sending' }), { status: UNCONFIRMED, waitFor: null, stamping: false });
  // Gone out, even with a stamp being made for its propagated copy: never sent again by itself.
  assert.equal(directMessageAtOpen({ dir: 'out', status: 'sending', stamping: true, wentOut: true }).status, UNCONFIRMED);
  assert.equal(directMessageAtOpen({ dir: 'out', status: 'queued', waitFor: 'stamp', stamping: true, wentOut: true }).status, UNCONFIRMED);
  for (const record of [
    { dir: 'out', status: 'queued', waitFor: 'stamp' },
    { dir: 'out', status: 'queued', waitFor: 'init' },
    { dir: 'out', status: 'queued', waitFor: 'propagation', wentOut: true },
    { dir: 'out', status: 'proved', wentOut: true },
    { dir: 'out', status: 'propagated', wentOut: true },
    { dir: 'out', status: 'failed', wentOut: true },
    { dir: 'out', status: UNCONFIRMED, wentOut: true },
    { dir: 'in', status: 'delivered' },
    null,
  ]) {
    assert.equal(directMessageAtOpen(record), null, JSON.stringify(record));
  }
});

test("a Group post: its members' envelopes that had gone out are unconfirmed, those not sent it yet carry on, the others stay", () => {
  const targets = ['m1', 'm2', 'm3', 'm4', 'm5'];
  const post = {
    dir: 'out', status: 'sending', targets,
    sends: {
      m1: { at: 1, name: null, state: 'confirmed' },
      m2: { at: 2, name: null, state: 'out' },
      m3: { at: 3, name: null, state: 'packed' },
      m4: { at: 4, name: null, state: 'failed' },
    },
  };
  const update = groupPostAtOpen(post);
  assert.equal(update.status, 'queued', 'm3 and m5 had not been sent it: it carries on to them');
  assert.equal(update.waitFor, 'init');
  assert.deepEqual(update.sends, { ...post.sends, m2: { at: 2, name: null, state: UNCONFIRMED } });
  assert.deepEqual(post.sends.m2.state, 'out', 'the stored record is not changed in place');
  assert.deepEqual(unconfirmedMembers({ ...post, ...update }), ['m2']);

  // Every member's envelope had gone out or was decided: unconfirmed.
  const gone = groupPostAtOpen({ dir: 'out', status: 'sending', targets: ['m1', 'm2'], sends: { m1: { state: 'confirmed' }, m2: { state: 'out' } } });
  assert.deepEqual(gone, { status: UNCONFIRMED, waitFor: null, sends: { m1: { state: 'confirmed' }, m2: { state: UNCONFIRMED } } });
  // All of them answered before the stop, its status not yet written: sent.
  assert.equal(groupPostAtOpen({ dir: 'out', status: 'sending', targets: ['m1'], sends: { m1: { state: 'confirmed' } } }).status, 'sent');
  // No member at all (a group of one): sent.
  assert.equal(groupPostAtOpen({ dir: 'out', status: 'sending', targets: [], sends: {} }).status, 'sent');
  // A post kept before its members were: unconfirmed, members not known.
  assert.deepEqual(groupPostAtOpen({ dir: 'out', status: 'sending' }), { status: UNCONFIRMED, waitFor: null });
  for (const record of [{ dir: 'out', status: 'sent', targets }, { dir: 'out', status: 'queued', waitFor: 'init' }, { dir: 'in', status: 'delivered' }]) {
    assert.equal(groupPostAtOpen(record), null);
  }
});

test("a Group post's status follows its members: sending while any is on its way, then unconfirmed, failed, or sent", () => {
  const t = ['a', 'b'];
  assert.equal(groupPostStatus(t, {}), 'sending');
  assert.equal(groupPostStatus(t, { a: { state: 'confirmed' }, b: { state: 'packed' } }), 'sending');
  assert.equal(groupPostStatus(t, { a: { state: 'confirmed' }, b: { state: 'out' } }), 'sending');
  assert.equal(groupPostStatus(t, { a: { state: UNCONFIRMED }, b: { state: 'failed' } }), UNCONFIRMED);
  assert.equal(groupPostStatus(t, { a: { state: 'confirmed' }, b: { state: 'failed' } }), 'failed');
  assert.equal(groupPostStatus(t, { a: { state: 'confirmed' }, b: { state: 'confirmed' } }), 'sent');
  assert.equal(groupPostStatus([], {}), 'sent');
});

test('a channel post that had gone out is unconfirmed until its echo; one that had not carries on', () => {
  assert.deepEqual(channelPostAtOpen({ dir: 'out', status: 'sending', wentOut: true }), { status: UNCONFIRMED });
  assert.deepEqual(channelPostAtOpen({ dir: 'out', status: 'sending', wentOut: false }), { status: 'queued', waitFor: 'init' });
  // Kept before the marks: it may have gone out.
  assert.deepEqual(channelPostAtOpen({ dir: 'out', status: 'sending' }), { status: UNCONFIRMED });
  for (const record of [{ dir: 'out', status: 'sent', wentOut: true }, { dir: 'out', status: 'failed', wentOut: true }, { dir: 'in' }]) {
    assert.equal(channelPostAtOpen(record), null);
  }
});

test('what an unconfirmed send says', () => {
  assert.equal(unconfirmedText({}, 'dm'), 'Not confirmed: the session stopped before its delivery was confirmed.');
  assert.equal(unconfirmedText({ targets: ['a', 'b', 'c'], sends: { a: { state: UNCONFIRMED }, b: { state: 'confirmed' }, c: { state: UNCONFIRMED } } }, 'group'),
    'Not confirmed for 2 of 3 members: the session stopped before their delivery was confirmed.');
  assert.equal(unconfirmedText({ targets: ['a'], sends: { a: { state: UNCONFIRMED } } }, 'group'),
    'Not confirmed for 1 of 1 member: the session stopped before its delivery to them was confirmed.');
  assert.equal(unconfirmedText({}, 'group'), 'Not confirmed: the session stopped before its delivery was confirmed.');
  assert.equal(unconfirmedText({}, 'channel'), 'Not confirmed: the session stopped before the node confirmed it. It shows as sent when the node hands it back.');
});
