// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Messages through a propagation node (LXMF_BEHAVIOUR.md §6.3, §7.3, §7.5,
// §8.3): the LXMF data and its transient id, the upload, the requests to
// `/get` and their answers, and the stamp the node asks.

import { concat, equal } from '../reticulum/bytes.js';
import { sha256 } from '../reticulum/crypto.js';
import * as msgpack from '../reticulum/msgpack.js';
import { ADDRESS_LENGTH } from './message.js';
import { PROPAGATION_STAMP_ROUNDS, findStamp, workblock } from './stamps.js';

export const GET_PATH = '/get';
/** The node's answers that are numbers (§6.3, §7.5). */
export const NodeError = Object.freeze({ NO_IDENTITY: 0xf0, NO_ACCESS: 0xf1, INVALID_STAMP: 0xf5 });
/**
 * Our rule (§8.3): the least an upload is stamped at. A node hands a message on
 * only to nodes that take its stamp, and one on the defaults of LXMF 1.3.2
 * takes 19.5: it announces a cost of 22.5 and a flexibility of 3.
 */
export const UPLOAD_COST = 20;
/** LXMF's delivery limit: a Resource carrying a message is taken up to 1,000 kilobytes (§7.2). */
export const DELIVERY_LIMIT_BYTES = 1000000;

/**
 * The LXMF data of a message for a propagation node (§6.3): the destination
 * hash, then the packed message without it, encrypted to the recipient
 * (`recipient` an Identity; `ratchet` its newest remembered ratchet or null).
 */
export async function lxmfData(message, recipient, { ratchet = null, random } = {}) {
  const encrypted = await recipient.encrypt(message.withoutDestination, { ratchet, random });
  return concat(message.destinationHash, encrypted);
}

/** The transient id: the full SHA-256 of the LXMF data, the message's id at the node. */
export async function transientIdOf(data) {
  return sha256(data);
}

/**
 * Our rule (§8.3): the cost the web client stamps an upload at: the node's
 * announced cost less its flexibility, a fraction rounded up, and never less
 * than `least`.
 */
export function stampCostFor(node, least = UPLOAD_COST) {
  return Math.max(least, Math.ceil((node?.stampCost ?? 0) - (node?.flexibility ?? 0)));
}

/** A propagation stamp of `cost` for a transient id (§8.3): 1,000 rounds; at cost 0, 32 zero bytes. */
export async function propagationStamp(transientId, cost, options = {}) {
  if (cost <= 0) return new Uint8Array(32);
  return findStamp(await workblock(transientId, PROPAGATION_STAMP_ROUNDS), cost, options);
}

/** The upload (§6.3): a msgpack array of the time (float64) and the entries (LXMF data then stamp). */
export function packUpload(time, entries) {
  return msgpack.encode([msgpack.float64(time), entries]);
}

/** `/get`'s request for the list of messages the node holds (§7.5). */
export function listRequest() {
  return [null, null];
}

/** Our rule (§7.5): the web client asks for one message at a time. */
export function getOneRequest(transientId) {
  return [[transientId], null];
}

/** Deletes messages at the node, asking for none. */
export function purgeRequest(transientIds) {
  return [null, transientIds];
}

/**
 * Reads `/get`'s answer (§7.5): an array of byte strings (transient ids for
 * the list, LXMF data for messages), or a number when the node refuses.
 * Gives `{ items }` or `{ error }`.
 */
export function readGetAnswer(value) {
  if (typeof value === 'number') return { error: value };
  if (value === null || value === undefined) return { error: 'the node could not make sense of the request' };
  if (!Array.isArray(value) || !value.every((v) => v instanceof Uint8Array)) return { error: 'an answer that is not a list of byte strings' };
  return { items: value };
}

/** True when a link packet from the node is its refusal of an upload, `[0xf5]` (§6.3). */
export function isUploadRefusal(plaintext) {
  try {
    const value = msgpack.decode(plaintext);
    return Array.isArray(value) && value.length === 1 && value[0] === NodeError.INVALID_STAMP;
  } catch {
    return false;
  }
}

/**
 * A fetched LXMF data (§7.3): it must start with the web client's own
 * delivery hash; the rest decrypts with its identity and ratchets. Gives the
 * packed message (that hash, then the plaintext), or null.
 */
export async function openLxmfData(data, ownHash, identity, ratchets = []) {
  if (!(data instanceof Uint8Array) || data.length <= ADDRESS_LENGTH) return null;
  if (!equal(data.subarray(0, ADDRESS_LENGTH), ownHash)) return null;
  const opened = await identity.decrypt(data.subarray(ADDRESS_LENGTH), { ratchets });
  return opened ? concat(ownHash, opened.plaintext) : null;
}

