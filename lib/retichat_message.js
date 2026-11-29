// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The web client's own readings of an LXMF message, beyond what lib/lxmf
// reads: the record app.js keeps of a received message, its Group entries
// (the Retichat field and the old top-level fields, retichat_field.js), a
// reaction (field 0x40), its attachments (0x05-0x07), and the custom
// triple 0xFB-0xFD that RFed's Distro messages use; and, for sending, how
// attachments go into the fields.
//
// Written for the switch off lib/rns, from LXMF_BEHAVIOUR.md §9, our own
// lib/ modules (retichat_field.js, group_sync.js, group_status.js,
// display_name.js) and the rules app.js's comments give. The old helpers
// these replace (lib/rns/lxmf/lxmf.js) are not opened here: what each did
// beyond those sources is switch question S1 (switch-tests/SWITCH_NOTES.md),
// and the readings marked "S1" below follow app.js's own account of them.

import { Buffer } from 'buffer';
import { toHex } from './reticulum/bytes.js';
import { Field } from './lxmf/fields.js';
import { Validity } from './lxmf/message.js';
import {
  RF_GROUP_ID, RF_GROUP_MEMBERS, RF_GROUP_NAME, RF_GROUP_ACTION, RF_GROUP_SENDER, RF_GROUP_RELAY_SEEN,
  RF_GROUP_RELAY_FOR, RF_GROUP_RELAY_DONE, RF_GROUP_MEMBER_KEYS, readGroupEntry, readStatuses, readPostId,
  readSentHash, topLevel,
} from './retichat_field.js';
import { inviteMembers } from './group_sync.js';
import { boundSenderKey } from './group_status.js';
import { decodePayload } from './display_name.js';

const FIELD_REACTION = Field.REACTION;
const FIELD_FILE_ATTACHMENTS = Field.FILE_ATTACHMENTS;
const FIELD_IMAGE = Field.IMAGE;
const FIELD_AUDIO = Field.AUDIO;
const FIELD_CUSTOM_TYPE = Field.CUSTOM_TYPE;
const FIELD_CUSTOM_DATA = Field.CUSTOM_DATA;
const FIELD_CUSTOM_META = Field.CUSTOM_META;

export { FIELD_FILE_ATTACHMENTS, FIELD_IMAGE, FIELD_AUDIO, FIELD_REACTION };

/** The Distro messages' 0xFB types (RFed SPEC §17.9, §17.11). */
export const DISTRO_TRANSFER_TYPE = 'rfed.distro.transfer';
export const DISTRO_SENT_TYPE = 'rfed.distro.sent';
/** Every Distro control message's 0xFB starts so. */
export const DISTRO_TYPE_PREFIX = 'rfed.distro.';

const strictUtf8 = new TextDecoder('utf-8', { fatal: true });
const HEX32 = /^[0-9a-f]{32}$/;

// ---- The received record -------------------------------------------------------------

/**
 * The record app.js keeps of a message lib/lxmf received (its `message`
 * event, or a message read on another path): `{ message, validity, method,
 * transientId }`. Its bytes as Buffers, as the app's stores and logs use
 * them; `signatureState` "validated", "invalid" or "unknown" (lib/lxmf's
 * "source unknown"); the name state its 0xD1 key 0 carries
 * (display_name.js decodePayload, from the payload's bytes); its reaction,
 * attachments and Group info read below; and, for an accept or a leave,
 * the key it carries for its own sender, when that key binds
 * (group_status.js boundSenderKey).
 */
export function messageRecord({ message, validity = Validity.SOURCE_UNKNOWN, method = null, transientId = null }) {
  const fields = message.fields instanceof Map ? message.fields : new Map();
  const sourceHex = toHex(message.sourceHash);
  const group = groupInfoOf(fields);
  const attachments = attachmentsOf(fields);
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
    packed: message.packed,
    packedPayload: Buffer.from(message.payload),
    displayName: decodePayload(message.payload),
    signatureState: signatureStateOf(validity),
    signatureValidated: validity === Validity.VALIDATED,
    reaction: reactionOf(fields),
    attachments,
    fieldsUnreadable: null,
    groupInfo: group,
    senderKey: group && (group.groupAction === 'accept' || group.groupAction === 'leave') ? boundSenderKey(group.memberKeys, sourceHex) : null,
  };
}

/** lib/lxmf's validity as the app's signature state. */
export function signatureStateOf(validity) {
  if (validity === Validity.VALIDATED) return 'validated';
  if (validity === Validity.INVALID) return 'invalid';
  return 'unknown';
}

// ---- Group entries --------------------------------------------------------------------------

/**
 * A message's Group entries, read as retichat_field.js reads them (each from
 * the Retichat field when it is there with its type, else from its old
 * top-level field), from a fields map keyed as the phones key it (lib/lxmf).
 * null when it carries no group id, or carries a Distro marker (a Distro's
 * own message is never a Group message, group_sync.js). Otherwise `{
 * groupId, groupName, groupAction, groupSender, members, membersCsv,
 * relaySeen, relayFor, relayDone, memberKeys, statuses, postId }`:
 * `groupId` is the id as sent (a reader checks it is 32 hex), `members` the
 * invite's list as the phones parse it (group_sync.js inviteMembers),
 * `memberKeys` a Map of hash to base64 key from the "hash:base64" pairs.
 */
export function groupInfoOf(fields) {
  if (!(fields instanceof Map)) return null;
  const type = customText(topLevel(fields, FIELD_CUSTOM_TYPE));
  if (type !== null && type.startsWith(DISTRO_TYPE_PREFIX)) return null;
  const groupId = readGroupEntry(fields, RF_GROUP_ID);
  if (groupId === null || groupId === undefined) return null;
  const membersCsv = readGroupEntry(fields, RF_GROUP_MEMBERS);
  const relaySeen = readGroupEntry(fields, RF_GROUP_RELAY_SEEN);
  return {
    groupId,
    groupName: readGroupEntry(fields, RF_GROUP_NAME),
    groupAction: readGroupEntry(fields, RF_GROUP_ACTION),
    groupSender: readGroupEntry(fields, RF_GROUP_SENDER),
    members: typeof membersCsv === 'string' ? inviteMembers(membersCsv) : [],
    membersCsv: typeof membersCsv === 'string' ? membersCsv : null,
    relaySeen: typeof relaySeen === 'string' ? relaySeen.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean) : [],
    relayFor: readGroupEntry(fields, RF_GROUP_RELAY_FOR),
    relayDone: readGroupEntry(fields, RF_GROUP_RELAY_DONE) === true,
    memberKeys: memberKeysOf(readGroupEntry(fields, RF_GROUP_MEMBER_KEYS)),
    statuses: readStatuses(fields),
    postId: readPostId(fields),
  };
}

/** The "hash:base64" pairs of GROUP_MEMBER_KEYS (comma separated) as a Map,
 *  hash lowercased; a pair not well formed is left out. */
function memberKeysOf(text) {
  const keys = new Map();
  if (typeof text !== 'string') return keys;
  for (const pair of text.split(',')) {
    const at = pair.indexOf(':');
    if (at < 0) continue;
    const hash = pair.slice(0, at).trim().toLowerCase();
    const key = pair.slice(at + 1).trim();
    if (HEX32.test(hash) && key && !keys.has(hash)) keys.set(hash, key);
  }
  return keys;
}

// ---- Reactions --------------------------------------------------------------------------------

/**
 * A message's reaction (field 0x40, LXMF_BEHAVIOUR.md §9: a map, key 0 the
 * hash of the message reacted to, key 1 the reaction as bin of UTF-8), or
 * null when it has none. `{ to, content }` when it reads; `{ problem }` when
 * it is a map but not a reaction a receiver takes; `{ notAMap: true, problem
 * }` when 0x40 is no map, and the message then goes on as one. `to` is the
 * 32-byte LXMF hash of a message, or the 16-byte id of a Group post. S1: the
 * exact checks and their wording.
 */
export function reactionOf(fields) {
  if (!(fields instanceof Map) || !fields.has(FIELD_REACTION)) return null;
  const value = fields.get(FIELD_REACTION);
  if (!(value instanceof Map)) return { notAMap: true, problem: 'its 0x40 is not a map' };
  const to = value.get(0);
  const content = value.get(1);
  if (!(to instanceof Uint8Array) || (to.length !== 32 && to.length !== 16)) return { problem: 'its target is not a 32-byte message hash or a 16-byte post id' };
  const text = typeof content === 'string' ? content : content instanceof Uint8Array ? utf8Text(content) : null;
  if (text === null) return { problem: 'its reaction is not text' };
  if (new TextEncoder().encode(text).length > 64) return { problem: 'its reaction is longer than 64 bytes' };
  return { to: Buffer.from(to), content: text };
}

/**
 * The 0x40 field of an outgoing reaction to `to` (a 32-byte LXMF hash, or a
 * 16-byte Group post id): throws when a receiver would not take it (reactionOf),
 * so nothing is applied or sent. `emoji` is the reaction, "" to take one back.
 */
export function outgoingReaction(to, emoji) {
  if (!(to instanceof Uint8Array) || (to.length !== 32 && to.length !== 16)) throw new TypeError('a reaction names a 32-byte message hash or a 16-byte post id');
  if (typeof emoji !== 'string') throw new TypeError('a reaction is text');
  if (new TextEncoder().encode(emoji).length > 64) throw new Error('a reaction is at most 64 bytes');
  return new Map([[0, Uint8Array.from(to)], [1, new TextEncoder().encode(emoji)]]);
}

// ---- Attachments ----------------------------------------------------------------------------

/**
 * A received message's attachments (LXMF_BEHAVIOUR.md §9): each of 0x05's
 * `[name, data]`, then 0x06's image and 0x07's audio, as `{ name, mime,
 * bytes, field }`. The list's `skipped` counts entries that are not well
 * formed. An image is named for its type ("image.webp"), audio "audio" with
 * its mode. The MIME type is ours, from the name (mimeForName), never one a
 * sender gave. S1: the names given to 0x06 and 0x07, and what counts as
 * malformed.
 */
export function attachmentsOf(fields) {
  const out = [];
  out.skipped = 0;
  if (!(fields instanceof Map)) return out;
  const files = fields.get(FIELD_FILE_ATTACHMENTS);
  if (files !== undefined) {
    if (!Array.isArray(files)) out.skipped++;
    else {
      for (const entry of files) {
        const name = Array.isArray(entry) ? textOf(entry[0]) : null;
        const data = Array.isArray(entry) ? entry[1] : null;
        if (name === null || !(data instanceof Uint8Array)) {
          out.skipped++;
          continue;
        }
        out.push({ name, mime: mimeForName(name), bytes: Buffer.from(data), field: FIELD_FILE_ATTACHMENTS });
      }
    }
  }
  const image = fields.get(FIELD_IMAGE);
  if (image !== undefined) {
    const type = Array.isArray(image) ? textOf(image[0]) : null;
    const data = Array.isArray(image) ? image[1] : null;
    if (type === null || !(data instanceof Uint8Array)) out.skipped++;
    else {
      const name = `image.${safeExtension(type) || 'bin'}`;
      out.push({ name, mime: mimeForName(name), bytes: Buffer.from(data), field: FIELD_IMAGE });
    }
  }
  const audio = fields.get(FIELD_AUDIO);
  if (audio !== undefined) {
    const mode = Array.isArray(audio) ? audio[0] : null;
    const data = Array.isArray(audio) ? audio[1] : null;
    if (!Number.isInteger(Number(mode)) || !(data instanceof Uint8Array)) out.skipped++;
    else out.push({ name: `audio-${Number(mode)}`, mime: 'application/octet-stream', bytes: Buffer.from(data), field: FIELD_AUDIO });
  }
  return out;
}

/** Whether a message carries an attachment field (0x05, 0x06 or 0x07). */
export function carriesAttachment(fields) {
  return fields instanceof Map && [FIELD_FILE_ATTACHMENTS, FIELD_IMAGE, FIELD_AUDIO].some((f) => fields.has(f));
}

/** Image types a bubble shows inline; any other is a download link. */
const IMAGE_TYPES = Object.freeze({ jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif' });

/** The MIME types the web client gives files, by extension: passive types only,
 *  so an object URL opened in a tab never runs as this page. Anything else is
 *  application/octet-stream (svg and html among them). */
const MIME_TYPES = Object.freeze({
  ...IMAGE_TYPES,
  txt: 'text/plain',
  mp3: 'audio/mpeg', ogg: 'audio/ogg', opus: 'audio/ogg', m4a: 'audio/mp4', wav: 'audio/wav',
  mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime',
});

function extensionOf(name) {
  const dot = String(name ?? '').lastIndexOf('.');
  return dot < 0 ? '' : String(name).slice(dot + 1).toLowerCase();
}

function safeExtension(type) {
  const ext = String(type).toLowerCase().replace(/^image\//, '');
  return /^[a-z0-9]{1,8}$/.test(ext) ? ext : '';
}

/** The MIME type the web client gives a file of this name. */
export function mimeForName(name) {
  return MIME_TYPES[extensionOf(name)] ?? 'application/octet-stream';
}

/** Whether an attachment record is a photo a bubble shows inline. */
export function isImageAttachment(attachment) {
  return Object.values(IMAGE_TYPES).includes(attachment?.mime);
}

/**
 * Which of the outgoing attachments named `names` goes as the image (0x06),
 * as `{ index, type }`, or null: the first whose name is a photo's
 * (jpg, jpeg, png, webp, gif). S1: the phones' own choice.
 */
export function outgoingImage(names) {
  const index = (names ?? []).findIndex((name) => Object.prototype.hasOwnProperty.call(IMAGE_TYPES, extensionOf(name)));
  if (index < 0) return null;
  const ext = extensionOf(names[index]);
  return { index, type: ext === 'jpg' ? 'jpeg' : ext };
}

/**
 * Puts outgoing attachments (`list`: `[[name, bytes], ...]`, as the app keeps
 * them) into `fields`: one photo as 0x06 `[type, bytes]` (outgoingImage), the
 * rest as 0x05 `[[name, bytes], ...]`. Nothing when `list` is empty.
 */
export function setAttachmentFields(fields, list) {
  if (!Array.isArray(list) || list.length === 0) return fields;
  const image = outgoingImage(list.map(([name]) => name));
  const files = list.filter((_, i) => i !== image?.index).map(([name, bytes]) => [String(name), Uint8Array.from(bytes)]);
  if (image) fields.set(FIELD_IMAGE, [image.type, Uint8Array.from(list[image.index][1])]);
  if (files.length) fields.set(FIELD_FILE_ATTACHMENTS, files);
  return fields;
}

// ---- The custom triple: RFed's Distro messages -------------------------------------

/** A 0xFB-0xFD value's text: a str, or a bin of valid UTF-8; else null (as the phones read it). */
export function customText(value) {
  if (typeof value === 'string') return value;
  if (value instanceof Uint8Array) return utf8Text(value);
  return null;
}

/** A message's custom triple, read under integer keys only (the fields are
 *  keyed as the phones key them): `{ type, data, meta }`, each text or null. */
export function routingFieldsOf(fields) {
  if (!(fields instanceof Map)) return { type: null, data: null, meta: null };
  return {
    type: customText(topLevel(fields, FIELD_CUSTOM_TYPE)),
    data: customText(topLevel(fields, FIELD_CUSTOM_DATA)),
    meta: customText(topLevel(fields, FIELD_CUSTOM_META)),
  };
}

/** A Distro control message's type (0xFB starting "rfed.distro."), else null. */
export function distroControlType(routing) {
  return typeof routing?.type === 'string' && routing.type.startsWith(DISTRO_TYPE_PREFIX) ? routing.type : null;
}

/** A Distro identity transfer's key text (0xFC, under 0xFB "rfed.distro.transfer"), else null. S1. */
export function distroTransferKey(routing) {
  return routing?.type === DISTRO_TRANSFER_TYPE && typeof routing.data === 'string' ? routing.data : null;
}

/**
 * A Distro sent copy (RFed SPEC §17.11; 0xFB "rfed.distro.sent"): `{ toHex,
 * byHex }`, the recipient (0xFC) when it is 32 lowercase hex, else null, and
 * the sending device (0xFD) as text, "" when there is none; null when the
 * message is no sent copy. S1.
 */
export function distroSentCopy(routing) {
  if (routing?.type !== DISTRO_SENT_TYPE) return null;
  const to = typeof routing.data === 'string' ? routing.data : null;
  return { toHex: to !== null && HEX32.test(to) ? to : null, byHex: typeof routing.meta === 'string' ? routing.meta.toLowerCase() : '' };
}

/** The LXMF hash a Distro Sync of a send names (key 12), as hex, or null. */
export function sentHashOf(fields) {
  return readSentHash(fields);
}

function utf8Text(bytes) {
  try {
    return strictUtf8.decode(bytes);
  } catch {
    return null;
  }
}

function textOf(value) {
  if (typeof value === 'string') return value;
  if (value instanceof Uint8Array) return utf8Text(value);
  return null;
}
