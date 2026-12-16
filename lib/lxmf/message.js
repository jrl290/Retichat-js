// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The LXMF message (LXMF_BEHAVIOUR.md §5): its payload, hash, signature and
// packed form, and how a received one is read.

import { concat, toHex, utf8 } from '../reticulum/bytes.js';
import { sha256 } from '../reticulum/crypto.js';
import { LINK_MDU, RNS_SINGLE_PLAINTEXT } from '../reticulum/packet.js';
import * as msgpack from '../reticulum/msgpack.js';
import { checkPayload, MAX_NESTING, PayloadRefused } from './payload.js';

// §9, Our rule (field numbers): a field is found only under a msgpack
// integer key, of any width, by its exact value; an entry under any other
// key (a float, even an integral one such as 12.0, a str, a bin, nil, a
// boolean) is no field. The keys inside d1 and inside a reaction (40) are
// read the same way. Each key is read from its own bytes, since a float 12.0
// and an integer 12 decode alike.
const INTEGER_KEY = (op) => op <= 0x7f || op >= 0xe0 || (op >= 0xcc && op <= 0xd3);
const READ_INSIDE = new Set([0xd1, 0x40]);

function mapAt(payload, at) {
  const op = payload[at];
  if (op >= 0x80 && op <= 0x8f) return { count: op & 0x0f, end: at + 1 };
  if (op === 0xde) return { count: (payload[at + 1] << 8) | payload[at + 2], end: at + 3 };
  if (op === 0xdf) return { count: new DataView(payload.buffer, payload.byteOffset + at + 1, 4).getUint32(0), end: at + 5 };
  return null;
}

function fieldsAt(payload, at, options, top) {
  const head = mapAt(payload, at);
  if (!head) return null;
  const out = new Map();
  let pos = head.end;
  for (let i = 0; i < head.count; i++) {
    const integer = INTEGER_KEY(payload[pos]);
    const key = msgpack.decodeAt(payload, pos, options);
    const value = msgpack.decodeAt(payload, key.end, options);
    if (integer && !out.has(key.value)) {
      const inside = top && READ_INSIDE.has(key.value) ? fieldsAt(payload, key.end, options, false) : null;
      out.set(key.value, inside ?? value.value);
    }
    pos = value.end;
  }
  return out;
}

/**
 * A received message's fields, by the field numbers of §9: `decoded` is the
 * fields map as decoded, given back as it is when the payload holds no
 * fields map; otherwise the fields are read again from the payload's bytes.
 */
export function keyedAsPhones(payload, decoded) {
  if (!(decoded instanceof Map)) return decoded;
  const options = { maxDepth: MAX_NESTING };
  const header = arrayHeaderLength(payload);
  let at = header.length;
  for (let i = 0; i < 3; i++) at = msgpack.decodeAt(payload, at, options).end;
  return fieldsAt(payload, at, options, true) ?? decoded;
}

export const ADDRESS_LENGTH = 16;
export const SIGNATURE_LENGTH = 64;
/** The two addresses and the signature, before the payload. */
export const HEADER_LENGTH = 2 * ADDRESS_LENGTH + SIGNATURE_LENGTH; // 96
/** LXMF's overhead: the header, the time and an allowance for the payload's structure (§5.3). */
export const OVERHEAD = 112;
/**
 * The most content that goes opportunistically (§5.3): one packet's
 * plaintext, with room for a transport id, less LXMF's overhead, of which
 * the packet leaves out the destination hash. It limits what is sent, not
 * what is taken: LXMF 1.1 sends up to 295.
 */
export const MAX_OPPORTUNISTIC_CONTENT = RNS_SINGLE_PLAINTEXT - (OVERHEAD - ADDRESS_LENGTH); // 287
/** The most content that goes in one link packet: the link MDU less LXMF's overhead (§5.3). */
export const MAX_LINK_PACKET_CONTENT = LINK_MDU - OVERHEAD; // 319

/** The three states of a received message (§5.4). */
export const Validity = Object.freeze({ VALIDATED: 'validated', INVALID: 'invalid', SOURCE_UNKNOWN: 'source unknown' });

const asBytes = (value) => (value instanceof Uint8Array ? value : utf8(String(value ?? '')));

/**
 * Makes a message (§5.1, §5.2, §5.3). `source` is the sender's Identity with
 * its private key; `destinationHash` and `sourceHash` are the two
 * `lxmf.delivery` addresses; `timestamp` is set once and kept, so packing
 * again gives the same bytes. `title` and `content` are bytes or text (sent
 * as bin of UTF-8); `fields` is a Map with integer keys. `stamp`, when given,
 * is the payload's fifth element, in neither the hash nor the signature.
 */
export async function packMessage({ source, destinationHash, sourceHash, timestamp, title = new Uint8Array(0), content = new Uint8Array(0), fields = new Map(), stamp = null }) {
  if (!(fields instanceof Map)) throw new TypeError('fields are a Map with integer keys');
  const elements = [msgpack.float64(timestamp), asBytes(title), asBytes(content), fields];
  const hashedPayload = msgpack.encode(elements);
  const hashedPart = concat(destinationHash, sourceHash, hashedPayload);
  const hash = await sha256(hashedPart);
  const signature = await source.sign(concat(hashedPart, hash));
  const payload = stamp ? msgpack.encode([...elements, stamp]) : hashedPayload;
  const packed = concat(destinationHash, sourceHash, signature, payload);
  return new Message({ destinationHash, sourceHash, signature, payload, hashedPayload, hash, timestamp, title: elements[1], content: elements[2], fields, stamp, packed });
}

/** A message, packed or read. */
export class Message {
  constructor(parts) {
    Object.assign(this, parts);
    this.hashHex = toHex(this.hash);
    this.sourceHashHex = toHex(this.sourceHash);
    this.destinationHashHex = toHex(this.destinationHash);
  }

  /** The content size as LXMF counts it: the packed payload's length less 16 (§5.3). */
  get contentSize() {
    return this.payload.length - 16;
  }

  /** The packed message without its destination hash: an opportunistic packet's plaintext (§6.1). */
  get withoutDestination() {
    return this.packed.subarray(ADDRESS_LENGTH);
  }

  /**
   * How it goes (§6.4, Our rule): opportunistically up to 287 bytes of
   * content, directly as a link packet while the packed message fits the link
   * MDU, otherwise directly as a Resource.
   */
  get representation() {
    if (this.contentSize <= MAX_OPPORTUNISTIC_CONTENT) return 'opportunistic';
    if (this.packed.length <= LINK_MDU) return 'packet';
    return 'resource';
  }

  /** The text of the content (UTF-8), for display. */
  get text() {
    return new TextDecoder('utf-8', { ignoreBOM: true }).decode(this.content);
  }
}

/** The source hash of a packed message, the 16 bytes after the destination hash: what the filter decides on (§7.4). */
export function sourceOf(packed) {
  return packed.length >= 2 * ADDRESS_LENGTH ? packed.slice(ADDRESS_LENGTH, 2 * ADDRESS_LENGTH) : null;
}

function arrayHeaderLength(bytes) {
  const op = bytes[0];
  if (op >= 0x90 && op <= 0x9f) return { length: 1, count: op & 0x0f };
  if (op === 0xdc && bytes.length >= 3) return { length: 3, count: (bytes[1] << 8) | bytes[2] };
  if (op === 0xdd && bytes.length >= 5) return { length: 5, count: new DataView(bytes.buffer, bytes.byteOffset).getUint32(1) };
  return null;
}

// §5.4, as the phones read elements 0 to 2. The time: a float or an integer
// is that number; anything else, and an integer above 2^63 - 1, reads as 0.
const INT64_MAX = (1n << 63n) - 1n;
const timeOf = (value) => (typeof value === 'number' ? value : typeof value === 'bigint' && value <= INT64_MAX ? Number(value) : 0);

// The title and the content: a bin as it is, a str as its UTF-8 (one that is
// not UTF-8 has already read as empty, §2), anything else as empty.
const textBytes = (value) => (value instanceof Uint8Array ? value : typeof value === 'string' ? utf8(value) : new Uint8Array(0));

/**
 * Reads a packed message (§5.4): destination hash, source hash, signature,
 * then the payload, one msgpack value: an array of at least four elements
 * whose element 3, the fields, is a map or nil. Bytes after that value are
 * not read, and elements after the fifth (the stamp) neither. Gives the
 * Message, or null when it is not a message. Throws PayloadRefused when the
 * payload breaks §2's rules.
 */
export async function readMessage(packed) {
  if (!(packed instanceof Uint8Array) || packed.length <= HEADER_LENGTH) return null;
  const destinationHash = packed.slice(0, ADDRESS_LENGTH);
  const sourceHash = packed.slice(ADDRESS_LENGTH, 2 * ADDRESS_LENGTH);
  const signature = packed.slice(2 * ADDRESS_LENGTH, HEADER_LENGTH);
  const payload = packed.slice(HEADER_LENGTH);
  let elements;
  try {
    checkPayload(payload);
    elements = msgpack.decodeAt(payload, 0, { maxDepth: MAX_NESTING }).value;
  } catch (error) {
    if (error instanceof PayloadRefused) throw error;
    return null; // not msgpack
  }
  // Our rule: a map is no payload, nor is an array of fewer than four.
  const header = arrayHeaderLength(payload);
  if (!header || header.count < 4 || !Array.isArray(elements)) return null;
  const fields = elements[3] === null ? new Map() : keyedAsPhones(payload, elements[3]); // nil: no fields
  if (!(fields instanceof Map)) return null;
  // §5.2: with a fifth element, the hashed part takes the first four elements
  // as received, under the header 94; without one, the payload as received.
  let hashedPayload = payload;
  if (header.count >= 5) {
    let at = header.length;
    for (let i = 0; i < 4; i++) at = msgpack.decodeAt(payload, at, { maxDepth: MAX_NESTING }).end;
    hashedPayload = concat(Uint8Array.of(0x94), payload.subarray(header.length, at));
  }
  const hash = await sha256(concat(destinationHash, sourceHash, hashedPayload));
  return new Message({
    destinationHash,
    sourceHash,
    signature,
    payload,
    hash,
    hashedPayload,
    timestamp: timeOf(elements[0]),
    title: textBytes(elements[1]),
    content: textBytes(elements[2]),
    fields,
    stamp: header.count >= 5 ? elements[4] : null,
    packed,
  });
}

/**
 * The message with its stamp (§8.4): the payload's fifth element. The stamp
 * is in neither the hash nor the signature (§5.2), so both stay, and the
 * payload is the four elements as packed, under the header 95, then the
 * stamp: the bytes packMessage gives with that stamp.
 */
export function withStamp(message, stamp) {
  const hashed = message.hashedPayload;
  if (hashed[0] !== 0x94) throw new Error('a stamp goes only on a message of four elements');
  const payload = concat(Uint8Array.of(0x95), hashed.subarray(1), msgpack.encode(stamp));
  const packed = concat(message.destinationHash, message.sourceHash, message.signature, payload);
  return new Message({ ...message, payload, stamp, packed });
}

/** The state of a read message (§5.4), given its source's identity, or null when that is not known. */
export async function validityOf(message, sourceIdentity) {
  if (!sourceIdentity) return Validity.SOURCE_UNKNOWN;
  const hashedPart = concat(message.destinationHash, message.sourceHash, message.hashedPayload);
  return (await sourceIdentity.verify(concat(hashedPart, message.hash), message.signature)) ? Validity.VALIDATED : Validity.INVALID;
}
