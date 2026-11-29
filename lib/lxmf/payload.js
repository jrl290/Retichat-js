// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Our rules on reading a payload (LXMF_BEHAVIOUR.md §2): a payload is
// refused whole when a map in it repeats a key, when a map has a map as a
// key or an array that holds a map, or when it nests deeper than 493
// levels. Keys compare as stock LXMF compares them: 1, 1.0 and true are one
// key, and a str never equals a bin. Stock LXMF cannot read such a payload,
// so taking it would show the web client a message no other client sees.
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

const decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Checks `bytes` (one msgpack value) against the rules above. Throws
 * PayloadRefused when it breaks one; returns normally otherwise. Bytes that
 * are not msgpack at all are left to the decoder to refuse.
 */
export function checkPayload(bytes, { maxNesting = MAX_NESTING } = {}) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  let nan = 0;

  const need = (n) => {
    if (at + n > bytes.length) throw new PayloadRefused('msgpack ends early');
  };
  const u8 = () => (need(1), bytes[at++]);
  const u16 = () => (need(2), (at += 2), view.getUint16(at - 2));
  const u32 = () => (need(4), (at += 4), view.getUint32(at - 4));
  const take = (n) => (need(n), (at += n), bytes.subarray(at - n, at));

  // Every number, bool included, compares by its value: true is 1, 1.0 is 1.
  const number = (v) => {
    if (typeof v === 'bigint') return { key: `n:${v}` };
    if (Number.isNaN(v)) return { key: `nan:${nan++}` }; // no NaN equals another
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
    const type = u8();
    return { key: `x:${type}:${toHex(take(n))}` };
  };

  function array(n, depth) {
    if (depth > maxNesting) throw new PayloadRefused(`the payload nests deeper than ${maxNesting} levels`);
    const keys = [];
    let holdsMap = false;
    for (let i = 0; i < n; i++) {
      const item = value(depth + 1);
      keys.push(item.key);
      if (item.isMap || item.holdsMap) holdsMap = true;
    }
    return { key: `a:[${keys.join(',')}]`, holdsMap };
  }

  function map(n, depth) {
    if (depth > maxNesting) throw new PayloadRefused(`the payload nests deeper than ${maxNesting} levels`);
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
      default: throw new PayloadRefused(`0x${op.toString(16)} is not a msgpack type`);
    }
  }

  value(1);
}
