// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The fields the web client reads and writes (LXMF_BEHAVIOUR.md §9), and
// its delivery-notification ticket.

import { toHex, utf8 } from '../reticulum/bytes.js';
import { systemRandom } from '../reticulum/crypto.js';

export const Field = Object.freeze({
  FILE_ATTACHMENTS: 0x05,
  IMAGE: 0x06,
  AUDIO: 0x07,
  TICKET: 0x0c,
  REACTION: 0x40,
  RETICHAT: 0xd1,
  CUSTOM_TYPE: 0xfb,
  CUSTOM_DATA: 0xfc,
  CUSTOM_META: 0xfd,
});

/** Our rule (§9): a new delivery-notification ticket, 8 random bytes as 16 lower-case hex characters (a str). */
export function newNotificationTicket(random = systemRandom) {
  return toHex(random(8));
}

/**
 * The delivery-notification ticket a received message carries back in field
 * 0c, as the str or as the 8 bytes in bin, or null. LXMF's own `[expires,
 * ticket]` is never one.
 */
export function notificationTicketOf(fields) {
  const value = fields.get(Field.TICKET);
  if (typeof value === 'string' && /^[0-9a-f]{16}$/.test(value)) return value;
  if (value instanceof Uint8Array && value.length === 8) return toHex(value);
  return null;
}

/** True for a message with the three marks of a delivery notification (§9): no content, no attachment, a ticket in 0c. */
export function isDeliveryNotification(message) {
  if (message.content.length !== 0) return false;
  const f = message.fields;
  if (f.has(Field.FILE_ATTACHMENTS) || f.has(Field.IMAGE) || f.has(Field.AUDIO)) return false;
  // §9: a message whose field 40 is a map is a reaction, never a
  // notification, whatever ticket it carries; a 40 that is no map is no
  // reaction, and the test goes on as if it had none.
  if (f.get(Field.REACTION) instanceof Map) return false;
  return notificationTicketOf(f) !== null;
}

/** LXMF's ticket in field 0c (§8.2): `{ expires, ticket }` when it has that form, else null. */
export function lxmfTicketOf(fields) {
  const value = fields.get(Field.TICKET);
  if (!Array.isArray(value) || value.length !== 2) return null;
  const [expires, ticket] = value;
  if (typeof expires !== 'number' || !Number.isFinite(expires) || !(ticket instanceof Uint8Array) || ticket.length !== 16) return null;
  return { expires, ticket };
}

/** The Message Display Name in Retichat's field (`d1` key 0), or null; a `d1` that is not a map is ignored. */
export function messageDisplayNameOf(fields) {
  const d1 = fields.get(Field.RETICHAT);
  if (!(d1 instanceof Map)) return null;
  const name = d1.get(0);
  return name instanceof Uint8Array ? new TextDecoder('utf-8', { ignoreBOM: true }).decode(name) : null;
}

/** Field 05: an array of `[name (str), data (bin)]`. */
export function attachmentsField(files) {
  return files.map(({ name, data }) => [String(name), data]);
}

/** Field 06: `[type (str, such as "webp"), data (bin)]`. */
export function imageField(type, data) {
  return [String(type), data];
}

/** Field 40: a reaction, a map of 00 the hash reacted to and 01 the reaction as bin of UTF-8. */
export function reactionField(messageHash, reaction) {
  return new Map([[0, messageHash], [1, utf8(reaction)]]);
}

