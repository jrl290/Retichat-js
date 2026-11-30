// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The record app.js keeps of a message lib/lxmf read: its bytes, its
// signature state, and the web client's own readings of it, which are
// lib/message_fields.js's (our helpers, moved out of the old LXMF code, S1
// and S2): its attachments, on the fields as lib/lxmf keys them (integer
// keys of any width, the way the phones key them; LXMF question L13); its
// reaction, and its Group entries and custom triple (`groupFields`), read
// from the payload's bytes as the old reader read them.

import { Buffer } from "./buffer_global.js";
import { toHex } from './reticulum/bytes.js';
import { Identity } from './reticulum/identity.js';
import { Validity, validityOf } from './lxmf/message.js';
import { attachmentsFromFields, extractGroupFields, groupFieldsOfPayload, readReaction } from './message_fields.js';
import { boundSenderKey } from './group_status.js';
import { decodePayload } from './display_name.js';

/**
 * The record app.js keeps of a message lib/lxmf received (its `message`
 * event, or a message read on another path): `{ message, validity, method,
 * transientId }`. Its bytes as Buffers, as the app's stores and logs use
 * them; `signatureState` "validated", "invalid" or "unknown" (lib/lxmf's
 * "source unknown"); the name state its 0xD1 key 0 carries
 * (display_name.js decodePayload, from the payload's bytes); its reaction
 * (message_fields.js readReaction, from the payload's bytes) and attachments
 * (attachmentsFromFields); `groupFields`, the Group entries and the custom
 * triple 0xFB-0xFD as its bytes hold them (groupFieldsOfPayload), which
 * every routing read takes, and `groupInfo` read from them
 * (extractGroupFields); and, for an accept or a leave, the key it carries
 * for its own sender, when that key binds (group_status.js boundSenderKey).
 */
export function messageRecord({ message, validity = Validity.SOURCE_UNKNOWN, method = null, transientId = null }) {
  const fields = message.fields instanceof Map ? message.fields : new Map();
  const sourceHex = toHex(message.sourceHash);
  const groupFields = groupFieldsOfPayload(message.payload);
  const group = extractGroupFields(groupFields);
  return {
    message,
    method,
    transientId,
    sourceHash: Buffer.from(message.sourceHash),
    destinationHash: Buffer.from(message.destinationHash),
    hash: Buffer.from(message.hash),
    signature: Buffer.from(message.signature),
    timestamp: Number(message.timestamp),
    title: Buffer.from(message.title ?? []),
    content: Buffer.from(message.content ?? []),
    fields,
    groupFields,
    packed: message.packed,
    packedPayload: Buffer.from(message.payload),
    displayName: decodePayload(message.payload),
    signatureState: signatureStateOf(validity),
    signatureValidated: validity === Validity.VALIDATED,
    reaction: readReaction(message.payload),
    attachments: attachmentsFromFields(fields),
    fieldsUnreadable: null,
    groupInfo: group,
    senderKey: group && (group.groupAction === 'accept' || group.groupAction === 'leave') ? boundSenderKey(group.memberKeys, sourceHex) : null,
  };
}

/**
 * The record of a received message (messageRecord) with its signature
 * checked as the web client checks it: under the key held for its source
 * (`event.validity`, as lib/lxmf found it), and, when none is held, an
 * accept or a leave under the key it carries for its own sender, once that
 * key binds (group_status.js boundSenderKey; DISPLAY_NAMES.md §7; Group.md,
 * "Verifying an accept or leave"). A key that does not bind is no key.
 */
export async function receivedRecord(event) {
  const record = messageRecord(event);
  if (record.signatureState === 'unknown' && record.senderKey) {
    const identity = await Identity.fromPublicKey(Uint8Array.from(record.senderKey));
    const validity = await validityOf(record.message, identity);
    record.signatureState = signatureStateOf(validity);
    record.signatureValidated = validity === Validity.VALIDATED;
  }
  return record;
}

/** lib/lxmf's validity as the app's signature state. */
export function signatureStateOf(validity) {
  if (validity === Validity.VALIDATED) return 'validated';
  if (validity === Validity.INVALID) return 'invalid';
  return 'unknown';
}

/**
 * A message's Group entries from a fields map (message_fields.js
 * extractGroupFields), or null: what the privacy filter's first look reads
 * (lib/lxmf's peekFields, keyed as the phones key fields: a float key at
 * the top is no field), before the message is read. Its record reads them
 * from the payload's bytes instead (`groupInfo`, as message_fields.js
 * groupInfo does). The two differ where a float key is written inside the
 * Retichat field: the look reads its number as an entry, the bytes read
 * none. Such a message passes the look as a Group message and is decided
 * by the record at the filter's second step, so it is never kept.
 */
export function groupInfoOf(fields) {
  return fields instanceof Map ? extractGroupFields(fields) : null;
}
