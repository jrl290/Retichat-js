// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The app data of LXMF announces (LXMF_BEHAVIOUR.md §4): a delivery
// address's, as the web client writes it and as a stock sender reads it, and
// a propagation node's.

import { toHex, utf8 } from '../reticulum/bytes.js';
import * as msgpack from '../reticulum/msgpack.js';

/** RFed's mark of a Distro Address in element 2 (RFed SPEC §17.10). */
export const DISTRO_MARK = 0xd0;
/** In element 2: the address can take compressed Resources. */
export const SUPPORTS_COMPRESSION = 0x00;

function nameOrNil(name) {
  if (name === null || name === undefined || name === '') return null;
  return name instanceof Uint8Array ? name : utf8(String(name));
}

/**
 * The web client's delivery announce (§4.1, Our rules): `[name or nil, nil,
 * []]`, every time. `name` is the user's Announce Display Name, empty by
 * default; element 2 is always an array without 0, so no stock sender
 * compresses for the web client.
 */
export function deliveryAppData(name = null) {
  return msgpack.encode([nameOrNil(name), null, []]);
}

/** A Distro Address's announce (§4.1): `[name or nil, nil, [0xD0]]`. */
export function distroAppData(name = null) {
  return msgpack.encode([nameOrNil(name), null, [DISTRO_MARK]]);
}

const isArray = Array.isArray;
const isNumber = (v) => typeof v === 'number' || typeof v === 'bigint';

/**
 * What a delivery announce's app data says (§4.1): `{ displayName,
 * stockDisplayName, stampCost, compression, distro }`.
 *
 * - `displayName` is the name as the web client reads it (Our rule): element
 *   0 whether a bin or a str, from its bytes as written, cleaned; a name that
 *   cleans to "Anonymous Peer", in any case, is none; and the web client's
 *   old ending, a space and the first 12 hex characters of the address in
 *   brackets, is taken off when `address` (the announcing address) is given.
 * - `stockDisplayName` is the name a stock client shows: element 0 only when
 *   it is a bin of UTF-8, any NUL removed and the ends trimmed.
 * - `compression` is whether a stock sender compresses for the address;
 *   `distro` whether element 2 holds RFed's mark.
 *
 * App data that is not an array is the name itself, for both readings.
 */
export function readDeliveryAppData(appData, { address = null } = {}) {
  const out = { displayName: null, stockDisplayName: null, stampCost: null, compression: true, distro: false };
  if (!appData || appData.length === 0) return out;
  let value;
  try {
    value = msgpack.decode(appData);
  } catch {
    value = undefined;
  }
  if (!isArray(value)) {
    // The old form: the app data is the name itself, for stock with nothing
    // removed or trimmed (§4.1).
    out.stockDisplayName = textOf(appData);
    out.displayName = webClientName(appData, address);
    return out;
  }
  const first = firstElement(appData);
  if (first) {
    if (first.bin) out.stockDisplayName = stockName(first.bytes);
    out.displayName = webClientName(first.bytes, address);
  }
  if (isNumber(value[1])) out.stampCost = Number(value[1]);
  if (value.length >= 3 && isArray(value[2])) {
    out.compression = value[2].some((v) => isNumber(v) && Number(v) === SUPPORTS_COMPRESSION);
    out.distro = value[2].some((v) => isNumber(v) && Number(v) === DISTRO_MARK);
  }
  return out;
}

// ignoreBOM: a leading U+FEFF is part of the name as written, not a mark to drop.
const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function textOf(bytes) {
  try {
    return strict.decode(bytes);
  } catch {
    return null; // bytes that are not UTF-8 give no name
  }
}

// White space as Python counts it, which stock trims off a name's ends
// (§4.1): Unicode's White_Space characters and U+001C to U+001F, 29 in all.
const isStockSpace = (cp) => isWhiteSpace(cp) || (cp >= 0x1c && cp <= 0x1f);

// Stock's reading of element 0 (§4.1): UTF-8, every U+0000 removed wherever
// it is, then white space trimmed off both ends; nothing else comes off. An
// empty name reads as the empty string.
function stockName(bytes) {
  const text = textOf(bytes);
  if (text === null) return null;
  const chars = [...text.replace(/\0/g, '')];
  let start = 0;
  let end = chars.length;
  while (start < end && isStockSpace(chars[start].codePointAt(0))) start++;
  while (end > start && isStockSpace(chars[end - 1].codePointAt(0))) end--;
  return chars.slice(start, end).join('');
}

// §4.1, step 2: Unicode's White_Space characters.
function isWhiteSpace(cp) {
  return (cp >= 0x09 && cp <= 0x0d) || cp === 0x20 || cp === 0x85 || cp === 0xa0 || cp === 0x1680 ||
    (cp >= 0x2000 && cp <= 0x200a) || cp === 0x2028 || cp === 0x2029 || cp === 0x202f || cp === 0x205f || cp === 0x3000;
}

// §4.1, step 3: the controls, the direction marks and controls, U+200B,
// U+2060 and U+FEFF.
function isRemoved(cp) {
  return cp <= 0x1f || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f) || cp === 0x200e || cp === 0x200f ||
    (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200b || cp === 0x2060 || cp === 0xfeff;
}

/** §4.1, steps 2 to 6: the cleaned name, or null when nothing is left. */
function cleanName(text) {
  const out = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    // White space first, so a tab, a line feed or U+0085 is a space, not a
    // removed control; no space at the start, and a run of them is one (a
    // removed character between two spaces does not part them).
    if (isWhiteSpace(cp)) {
      if (out.length && out[out.length - 1] !== ' ') out.push(' ');
    } else if (!isRemoved(cp)) {
      out.push(ch);
    }
  }
  const cut = out.slice(0, 64); // 64 Unicode scalar values
  while (cut.length && (cut[cut.length - 1] === ' ' || cut[cut.length - 1] === '\u200d')) cut.pop();
  return cut.length ? cut.join('') : null;
}

// The web client's own old form: the name, a space, then the first 12 hex
// characters of its address in round brackets, either case.
const OLD_ENDING = /^(.+) \(([0-9a-f]{12})\)$/is;

// The web client's reading (Our rule, §4.1): cleaned; then the placeholder
// "anonymous peer", in any case, is none; then the old ending comes off,
// only the last, only when its hex is the announcing address's own and
// something comes before it.
function webClientName(bytes, address) {
  const text = textOf(bytes);
  if (text === null) return null;
  let name = cleanName(text);
  if (name === null || name.toLowerCase() === 'anonymous peer') return null;
  if (address) {
    const m = OLD_ENDING.exec(name.trim());
    if (m && m[2].toLowerCase() === toHex(address).slice(0, 12) && m[1].trim() !== '') name = m[1].trim();
  }
  return name;
}

// Element 0 of a msgpack array, when it is a bin or a str: its bytes as
// written, and which of the two it is. Null for anything else.
function firstElement(b) {
  const op = b[0];
  let at;
  if (op >= 0x91 && op <= 0x9f) at = 1;
  else if (op === 0xdc && b.length >= 3 && ((b[1] << 8) | b[2]) > 0) at = 3;
  else if (op === 0xdd && b.length >= 5 && (b[1] | b[2] | b[3] | b[4]) !== 0) at = 5;
  else return null;
  const t = b[at];
  const be = (from, n) => {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + b[from + i];
    return v;
  };
  let bin;
  let lengthBytes;
  if (t >= 0xa0 && t <= 0xbf) {
    const start = at + 1;
    const length = t & 0x1f;
    return start + length <= b.length ? { bin: false, bytes: b.subarray(start, start + length) } : null;
  } else if (t === 0xc4 || t === 0xc5 || t === 0xc6) {
    bin = true;
    lengthBytes = 1 << (t - 0xc4);
  } else if (t === 0xd9 || t === 0xda || t === 0xdb) {
    bin = false;
    lengthBytes = 1 << (t - 0xd9);
  } else {
    return null;
  }
  if (at + 1 + lengthBytes > b.length) return null;
  const length = be(at + 1, lengthBytes);
  const start = at + 1 + lengthBytes;
  return start + length <= b.length ? { bin, bytes: b.subarray(start, start + length) } : null;
}

/**
 * A propagation node's announce data (§4.2). Gives null unless it is valid
 * as stock LXMF takes it: at least seven elements; 1, 3 and 4 numbers; 2 a
 * bool; 5 an array whose first three elements are numbers; 6 a map.
 */
export function readPropagationAppData(appData) {
  let value;
  try {
    value = msgpack.decode(appData);
  } catch {
    return null;
  }
  if (!isArray(value) || value.length < 7) return null;
  const [, nodeTime, enabled, transferLimit, syncLimit, costs, metadata] = value;
  if (!isNumber(nodeTime) || !isNumber(transferLimit) || !isNumber(syncLimit)) return null;
  if (typeof enabled !== 'boolean') return null;
  if (!isArray(costs) || costs.length < 3 || !costs.slice(0, 3).every(isNumber)) return null;
  if (!(metadata instanceof Map)) return null;
  const name = metadata.get(1);
  return {
    nodeTime: Number(nodeTime),
    enabled,
    transferLimitKb: Number(transferLimit),
    syncLimitKb: Number(syncLimit),
    stampCost: Number(costs[0]),
    flexibility: Number(costs[1]),
    peeringCost: Number(costs[2]),
    name: name instanceof Uint8Array ? new TextDecoder('utf-8', { ignoreBOM: true }).decode(name) : null,
  };
}
