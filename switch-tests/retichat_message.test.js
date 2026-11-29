// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The record app.js keeps of a received message (lib/retichat_message.js),
// read with our own helpers in lib/message_fields.js on the fields as
// lib/lxmf keys them.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Identity } from '../lib/reticulum/identity.js';
import { toHex, utf8 } from '../lib/reticulum/bytes.js';
import { packMessage, readMessage, Validity } from '../lib/lxmf/message.js';
import { addressOf } from '../lib/hashes.js';
import { applyGroupFields } from '../lib/retichat_field.js';
import { messageRecord, groupInfoOf } from '../lib/retichat_message.js';

async function received(fields, { content = '' } = {}) {
  const alice = await Identity.create();
  const bob = await Identity.create();
  const message = await packMessage({
    source: alice,
    destinationHash: addressOf(bob.publicKey, 'lxmf.delivery'),
    sourceHash: addressOf(alice.publicKey, 'lxmf.delivery'),
    timestamp: 1795990000.5,
    title: '',
    content,
    fields,
  });
  return messageRecord({ message: await readMessage(message.packed), validity: Validity.VALIDATED, method: 'direct' });
}

test('attachments: a file by its name, an image by its type as sent, audio by its mode', async () => {
  const record = await received(new Map([
    [0x05, [['notes.txt', utf8('hello')], ['no data']]],
    [0x06, ['png', Uint8Array.of(1, 2, 3)]],
    [0x07, [0x10, Uint8Array.of(4)]],
  ]), { content: 'with attachments' });
  assert.deepEqual(record.attachments.map((a) => [a.name, a.mime, a.field]), [
    ['notes.txt', 'text/plain', 0x05],
    ['png', 'image/png', 0x06],
    ['audio.ogg', 'audio/ogg', 0x07],
  ]);
  assert.equal(record.attachments.skipped, 1, 'the entry with no data is skipped');
  assert.equal(record.reaction, null);
  assert.equal(record.groupInfo, null);
  assert.equal(record.signatureState, 'validated');
});

test('a reaction is read from the payload\'s bytes', async () => {
  const to = new Uint8Array(32).fill(7);
  const record = await received(new Map([[0x40, new Map([[0, to], [1, utf8('👍')]])]]));
  assert.equal(toHex(record.reaction.to), toHex(to));
  assert.equal(record.reaction.content, '👍');
  const notAMap = await received(new Map([[0x40, 'thumbs up']]));
  assert.equal(notAMap.reaction.notAMap, true);
});

test('Group entries, read from the payload\'s bytes: an id of 32 hex is read lowercased', async () => {
  const groupId = 'ABCDEF0123456789ABCDEF0123456789';
  const fields = new Map();
  applyGroupFields(fields, { groupId, groupName: 'Switch group', groupAction: 'message' });
  const record = await received(fields, { content: 'a post' });
  assert.equal(record.groupInfo.groupId, groupId.toLowerCase());
  assert.equal(record.groupInfo.groupName, 'Switch group');
  assert.equal(record.groupInfo.groupAction, 'message');
  assert.ok(record.groupFields instanceof Map && record.groupFields.size > 0, 'the routing reads take the entries as the bytes hold them');
  // The filter's first look reads the same entries from a decoded map.
  assert.deepEqual(groupInfoOf(fields), record.groupInfo);
});
