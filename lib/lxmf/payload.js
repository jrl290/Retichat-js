// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Our rules on reading a payload (LXMF_BEHAVIOUR.md §2): a payload is
// refused whole when, in any map or array at any depth, a map repeats a key,
// a map has a map as a key or an array that holds a map at any depth, or a
// value lies deeper than 493. Stock LXMF cannot read such a payload, so
// taking it would show the web client a message no other client sees.
//
// Depth: the payload is at 0, its elements (the fields map among them) at 1,
// and anything in an array or a map, keys included, one deeper than what
// holds it; every value counts, a scalar as much as a container.
//
// Two keys are one when stock LXMF takes them as equal: numbers and booleans
// of one value, compared exactly (1, 1.0 and true; 0, -0.0 and false; NaN
// equals nothing); str of the same code points, bin of the same bytes, never
// a str and a bin; nil and nil; ext of the same type and data, a timestamp
// (type -1) by the instant it names, to the microsecond. An array key is
// never compared with another key.
//
// This walks the msgpack bytes themselves, since a decoded map has already
// merged its repeated keys.

import { toHex } from '../reticulum/bytes.js';

export const MAX_NESTING = 493;

export class PayloadRefused extends Error {
  constructor(message) {
    super(message);
    this.name = 'PayloadRefused';
  }
}

/** Bytes that are not one msgpack value: no payload at all, so not a message (§5.4), not refused whole. */
export class NotMsgpack extends Error {
  constructor(message) {
    super(message);
    this.name = 'NotMsgpack';
  }
}

// ignoreBOM: a str's code points as written, a leading U+FEFF among them, so
// "\ufeffa" and "a" are two keys, as for stock LXMF.
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Checks the msgpack value at the start of `bytes` against the rules above;
 * bytes after it are not read (§5.4). Throws PayloadRefused when it breaks
 * one, and NotMsgpack when the bytes are not a msgpack value (a byte that is
 * no msgpack type, or a value that ends early). Otherwise gives
 * `{ deepest }`, the depth of its deepest value.
 */
export function checkPayload(bytes, { maxNesting = MAX_NESTING } = {}) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  let unique = 0; // keys that equal no other: NaN, and arrays
  let deepest = 0;

  const need = (n) => {
    if (at + n > bytes.length) throw new NotMsgpack('msgpack ends early');
  };
  const u8 = () => (need(1), bytes[at++]);
  const u16 = () => (need(2), (at += 2), view.getUint16(at - 2));
  const u32 = () => (need(4), (at += 4), view.getUint32(at - 4));
  const take = (n) => (need(n), (at += n), bytes.subarray(at - n, at));

  // Every number, bool included, compares by its value: true is 1, 1.0 is 1.
  const number = (v) => {
    if (typeof v === 'bigint') return { key: `n:${v}` };
    if (Number.isNaN(v)) return { key: `never:${unique++}` }; // NaN equals no key, not even NaN
    if (Number.isInteger(v)) return { key: `n:${BigInt(v)}` };
    return { key: `n:${v}` };
  };
  const str = (n) => {
    const raw = take(n);
    let text = '';
    try {
      text = decoder.decode(raw);
    } catch {
      text = ''; // Our rule (§2): broken UTF-8 reads as the empty string
    }
    return { key: `s:${text}` };
  };
  const bin = (n) => ({ key: `b:${toHex(take(n))}` });
  const ext = (n) => {
    const byte = u8();
    const type = byte > 127 ? byte - 256 : byte;
    const data = take(n);
    if (type === -1) {
      const instant = timestampMicros(data);
      if (instant !== null) return { key: `t:${instant}` };
    }
    return { key: `x:${type}:${toHex(data)}` };
  };

  function array(n, depth) {
    let holdsMap = false;
    for (let i = 0; i < n; i++) {
      const item = value(depth + 1);
      if (item.isMap || item.holdsMap) holdsMap = true;
    }
    return { key: `never:${unique++}`, holdsMap }; // an array key is never compared
  }

  function map(n, depth) {
    const seen = new Set();
    for (let i = 0; i < n; i++) {
      const key = value(depth + 1);
      if (key.isMap) throw new PayloadRefused('a map has a map as a key');
      if (key.holdsMap) throw new PayloadRefused('a map has as a key an array that holds a map');
      if (seen.has(key.key)) throw new PayloadRefused('a map repeats a key');
      seen.add(key.key);
      value(depth + 1);
    }
    return { key: `m:${n}:${at}`, isMap: true };
  }

  function value(depth) {
    if (depth > maxNesting) throw new PayloadRefused(`a value lies deeper than ${maxNesting}`);
    if (depth > deepest) deepest = depth;
    const op = u8();
    if (op <= 0x7f) return number(op);
    if (op >= 0xe0) return number(op - 0x100);
    if (op >= 0x80 && op <= 0x8f) return map(op & 0x0f, depth);
    if (op >= 0x90 && op <= 0x9f) return array(op & 0x0f, depth);
    if (op >= 0xa0 && op <= 0xbf) return str(op & 0x1f);
    switch (op) {
      case 0xc0: return { key: 'nil' };
      case 0xc2: return number(0);
      case 0xc3: return number(1);
      case 0xc4: return bin(u8());
      case 0xc5: return bin(u16());
      case 0xc6: return bin(u32());
      case 0xc7: return ext(u8());
      case 0xc8: return ext(u16());
      case 0xc9: return ext(u32());
      case 0xca: { need(4); at += 4; return number(view.getFloat32(at - 4)); }
      case 0xcb: { need(8); at += 8; return number(view.getFloat64(at - 8)); }
      case 0xcc: return number(u8());
      case 0xcd: return number(u16());
      case 0xce: return number(u32());
      case 0xcf: { need(8); at += 8; return number(view.getBigUint64(at - 8)); }
      case 0xd0: { const v = u8(); return number(v > 127 ? v - 256 : v); }
      case 0xd1: { const v = u16(); return number(v > 32767 ? v - 65536 : v); }
      case 0xd2: { need(4); at += 4; return number(view.getInt32(at - 4)); }
      case 0xd3: { need(8); at += 8; return number(view.getBigInt64(at - 8)); }
      case 0xd4: return ext(1);
      case 0xd5: return ext(2);
      case 0xd6: return ext(4);
      case 0xd7: return ext(8);
      case 0xd8: return ext(16);
      case 0xd9: return str(u8());
      case 0xda: return str(u16());
      case 0xdb: return str(u32());
      case 0xdc: return array(u16(), depth);
      case 0xdd: return array(u32(), depth);
      case 0xde: return map(u16(), depth);
      case 0xdf: return map(u32(), depth);
      default: throw new NotMsgpack(`0x${op.toString(16)} is not a msgpack type`);
    }
  }

  value(0);
  return { deepest };
}

// The instant a msgpack timestamp (ext type -1) names, in microseconds, or
// null when its data is not one of the three forms.
function timestampMicros(data) {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let seconds;
  let nanos;
  if (data.length === 4) {
    seconds = BigInt(view.getUint32(0));
    nanos = 0n;
  } else if (data.length === 8) {
    const all = view.getBigUint64(0);
    nanos = all >> 34n;
    seconds = all & 0x3ffffffffn;
  } else if (data.length === 12) {
    nanos = BigInt(view.getUint32(0));
    seconds = view.getBigInt64(4);
  } else {
    return null;
  }
  return (seconds * 1000000n + nanos / 1000n).toString();
}
