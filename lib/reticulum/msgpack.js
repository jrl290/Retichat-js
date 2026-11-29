// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// msgpack, written from the msgpack specification
// (https://github.com/msgpack/msgpack/blob/master/spec.md), with the rules
// of RETICULUM_BEHAVIOUR.md §2.5:
//
//   - Uint8Array is written as bin, never str; a string is written as str;
//   - a whole number takes its smallest form (unsigned forms for 0 and up);
//   - a number that is not whole is written as float64 (`cb`); wrap a whole
//     number in `float64()` to write it as float64 too (times, round trips);
//   - null and undefined are written as nil (`c0`);
//   - a Map, or a plain object, is written with its keys in insertion order.
//
// Reading gives numbers (BigInt for a 64-bit integer outside the safe
// range), strings, Uint8Array copies for bin, arrays, and Map for every map.
// A str whose bytes are not valid UTF-8 reads as '' and the rest of the
// structure reads as written (Our rule, §2.5).

/** A number to be written as float64 even when it is whole. */
export class Float64 {
  constructor(value) {
    this.value = Number(value);
  }
  valueOf() {
    return this.value;
  }
}

/** `value` written as msgpack float64. */
export function float64(value) {
  return new Float64(value);
}

/** Bytes that are already msgpack, written as they are. */
export class Raw {
  constructor(bytes) {
    if (!(bytes instanceof Uint8Array)) throw new TypeError('Raw takes msgpack bytes');
    this.bytes = bytes;
  }
}

/** `bytes` (already msgpack) to be placed in a structure as they are. */
export function raw(bytes) {
  return new Raw(bytes);
}

/** An ext value, kept as read. */
export class Ext {
  constructor(type, data) {
    this.type = type;
    this.data = data;
  }
}

export class MsgpackError extends Error {}

// The deepest value read or written unless the caller says otherwise
// (`maxDepth`; the top value is at depth 0). A guard of ours against too deep
// a stack: the description sets no limit. LXMF payloads, which may go to
// 493, are checked by their own rules and pass their own limit.
const MAX_DEPTH = 256;

class Writer {
  constructor() {
    this.buf = new Uint8Array(256);
    this.view = new DataView(this.buf.buffer);
    this.len = 0;
  }
  room(n) {
    if (this.len + n <= this.buf.length) return;
    let size = this.buf.length * 2;
    while (size < this.len + n) size *= 2;
    const next = new Uint8Array(size);
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
    this.view = new DataView(next.buffer);
  }
  u8(v) {
    this.room(1);
    this.buf[this.len++] = v;
  }
  u16(v) {
    this.room(2);
    this.view.setUint16(this.len, v);
    this.len += 2;
  }
  u32(v) {
    this.room(4);
    this.view.setUint32(this.len, v);
    this.len += 4;
  }
  u64(v) {
    this.room(8);
    this.view.setBigUint64(this.len, BigInt.asUintN(64, BigInt(v)));
    this.len += 8;
  }
  f64(v) {
    this.room(8);
    this.view.setFloat64(this.len, v);
    this.len += 8;
  }
  bytes(b) {
    this.room(b.length);
    this.buf.set(b, this.len);
    this.len += b.length;
  }
  result() {
    return this.buf.slice(0, this.len);
  }
}

function writeInt(w, n) {
  // n is a safe integer or a BigInt.
  const big = typeof n === 'bigint';
  const v = big ? n : BigInt(n);
  if (v >= 0n) {
    if (v <= 0x7fn) w.u8(Number(v));
    else if (v <= 0xffn) { w.u8(0xcc); w.u8(Number(v)); }
    else if (v <= 0xffffn) { w.u8(0xcd); w.u16(Number(v)); }
    else if (v <= 0xffffffffn) { w.u8(0xce); w.u32(Number(v)); }
    else if (v <= 0xffffffffffffffffn) { w.u8(0xcf); w.u64(v); }
    else throw new MsgpackError('integer too large for msgpack');
  } else {
    if (v >= -32n) w.u8(Number(v) & 0xff);
    else if (v >= -128n) { w.u8(0xd0); w.u8(Number(v) & 0xff); }
    else if (v >= -32768n) { w.u8(0xd1); w.u16(Number(v) & 0xffff); }
    else if (v >= -2147483648n) { w.u8(0xd2); w.u32(Number(BigInt.asUintN(32, v))); }
    else if (v >= -9223372036854775808n) { w.u8(0xd3); w.u64(BigInt.asUintN(64, v)); }
    else throw new MsgpackError('integer too small for msgpack');
  }
}

function writeStr(w, s) {
  const b = new TextEncoder().encode(s);
  if (b.length <= 31) w.u8(0xa0 | b.length);
  else if (b.length <= 0xff) { w.u8(0xd9); w.u8(b.length); }
  else if (b.length <= 0xffff) { w.u8(0xda); w.u16(b.length); }
  else { w.u8(0xdb); w.u32(b.length); }
  w.bytes(b);
}

function writeBin(w, b) {
  if (b.length <= 0xff) { w.u8(0xc4); w.u8(b.length); }
  else if (b.length <= 0xffff) { w.u8(0xc5); w.u16(b.length); }
  else { w.u8(0xc6); w.u32(b.length); }
  w.bytes(b);
}

function writeLength(w, n, fix, fixMax, op16, op32) {
  if (n <= fixMax) w.u8(fix | n);
  else if (n <= 0xffff) { w.u8(op16); w.u16(n); }
  else { w.u8(op32); w.u32(n); }
}

function writeValue(w, value, depth) {
  if (depth > w.maxDepth) throw new MsgpackError('structure nested too deeply');
  if (value === null || value === undefined) return w.u8(0xc0);
  if (value === false) return w.u8(0xc2);
  if (value === true) return w.u8(0xc3);
  if (typeof value === 'number') {
    if (Number.isSafeInteger(value)) return writeInt(w, value);
    w.u8(0xcb);
    return w.f64(value);
  }
  if (typeof value === 'bigint') return writeInt(w, value);
  if (typeof value === 'string') return writeStr(w, value);
  if (value instanceof Uint8Array) return writeBin(w, value);
  if (value instanceof Float64) {
    w.u8(0xcb);
    return w.f64(value.value);
  }
  if (value instanceof Raw) return w.bytes(value.bytes);
  if (value instanceof Ext) {
    const n = value.data.length;
    const fixed = { 1: 0xd4, 2: 0xd5, 4: 0xd6, 8: 0xd7, 16: 0xd8 }[n];
    if (fixed) w.u8(fixed);
    else if (n <= 0xff) { w.u8(0xc7); w.u8(n); }
    else if (n <= 0xffff) { w.u8(0xc8); w.u16(n); }
    else { w.u8(0xc9); w.u32(n); }
    w.u8(value.type & 0xff);
    return w.bytes(value.data);
  }
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
    throw new MsgpackError('only Uint8Array is written as bin');
  }
  if (Array.isArray(value)) {
    writeLength(w, value.length, 0x90, 15, 0xdc, 0xdd);
    for (const item of value) writeValue(w, item, depth + 1);
    return;
  }
  if (value instanceof Map) {
    writeLength(w, value.size, 0x80, 15, 0xde, 0xdf);
    for (const [k, v] of value) {
      writeValue(w, k, depth + 1);
      writeValue(w, v, depth + 1);
    }
    return;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value);
    writeLength(w, keys.length, 0x80, 15, 0xde, 0xdf);
    for (const k of keys) {
      writeStr(w, k);
      writeValue(w, value[k], depth + 1);
    }
    return;
  }
  throw new MsgpackError(`cannot write a ${typeof value} as msgpack`);
}

/** `value` as msgpack bytes. Options: `maxDepth` (256 unless given), the deepest value it writes. */
export function encode(value, options = {}) {
  const w = new Writer();
  w.maxDepth = options.maxDepth ?? MAX_DEPTH;
  writeValue(w, value, 0);
  return w.result();
}

class Reader {
  constructor(bytes, offset, options) {
    this.b = bytes;
    this.at = offset;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.wrapFloats = !!options.wrapFloats;
    this.maxDepth = options.maxDepth ?? MAX_DEPTH;
  }
  need(n) {
    if (this.at + n > this.b.length) throw new MsgpackError('msgpack ends early');
  }
  u8() {
    this.need(1);
    return this.b[this.at++];
  }
  u16() {
    this.need(2);
    const v = this.view.getUint16(this.at);
    this.at += 2;
    return v;
  }
  u32() {
    this.need(4);
    const v = this.view.getUint32(this.at);
    this.at += 4;
    return v;
  }
  take(n) {
    this.need(n);
    const out = this.b.slice(this.at, this.at + n);
    this.at += n;
    return out;
  }
  skip(n) {
    this.need(n);
    const start = this.at;
    this.at += n;
    return this.b.subarray(start, this.at);
  }
}

function readU64(r, signed) {
  r.need(8);
  const v = signed ? r.view.getBigInt64(r.at) : r.view.getBigUint64(r.at);
  r.at += 8;
  if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(v);
  return v;
}

function readStr(r, n) {
  const bytes = r.skip(n);
  try {
    // ignoreBOM: a leading U+FEFF is a character of the str, kept as written.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return ''; // Our rule (§2.5): broken UTF-8 reads as the empty string.
  }
}

function readFloat(r, width) {
  r.need(width);
  const v = width === 4 ? r.view.getFloat32(r.at) : r.view.getFloat64(r.at);
  r.at += width;
  return r.wrapFloats ? new Float64(v) : v;
}

function readArray(r, n, depth) {
  const out = new Array(n);
  for (let i = 0; i < n; i++) out[i] = readValue(r, depth + 1);
  return out;
}

function readMap(r, n, depth) {
  const out = new Map();
  for (let i = 0; i < n; i++) {
    const k = readValue(r, depth + 1);
    out.set(k, readValue(r, depth + 1));
  }
  return out;
}

function readExt(r, n) {
  const type = r.u8();
  return new Ext(type > 127 ? type - 256 : type, r.take(n));
}

function readValue(r, depth) {
  if (depth > r.maxDepth) throw new MsgpackError('structure nested too deeply');
  const op = r.u8();
  if (op <= 0x7f) return op;
  if (op >= 0xe0) return op - 0x100;
  if (op >= 0x80 && op <= 0x8f) return readMap(r, op & 0x0f, depth);
  if (op >= 0x90 && op <= 0x9f) return readArray(r, op & 0x0f, depth);
  if (op >= 0xa0 && op <= 0xbf) return readStr(r, op & 0x1f);
  switch (op) {
    case 0xc0: return null;
    case 0xc2: return false;
    case 0xc3: return true;
    case 0xc4: return r.take(r.u8());
    case 0xc5: return r.take(r.u16());
    case 0xc6: return r.take(r.u32());
    case 0xc7: return readExt(r, r.u8());
    case 0xc8: return readExt(r, r.u16());
    case 0xc9: return readExt(r, r.u32());
    case 0xca: return readFloat(r, 4);
    case 0xcb: return readFloat(r, 8);
    case 0xcc: return r.u8();
    case 0xcd: return r.u16();
    case 0xce: return r.u32();
    case 0xcf: return readU64(r, false);
    case 0xd0: { const v = r.u8(); return v > 127 ? v - 256 : v; }
    case 0xd1: { const v = r.u16(); return v > 32767 ? v - 65536 : v; }
    case 0xd2: { const v = r.u32(); return v > 2147483647 ? v - 4294967296 : v; }
    case 0xd3: return readU64(r, true);
    case 0xd4: return readExt(r, 1);
    case 0xd5: return readExt(r, 2);
    case 0xd6: return readExt(r, 4);
    case 0xd7: return readExt(r, 8);
    case 0xd8: return readExt(r, 16);
    case 0xd9: return readStr(r, r.u8());
    case 0xda: return readStr(r, r.u16());
    case 0xdb: return readStr(r, r.u32());
    case 0xdc: return readArray(r, r.u16(), depth);
    case 0xdd: return readArray(r, r.u32(), depth);
    case 0xde: return readMap(r, r.u16(), depth);
    case 0xdf: return readMap(r, r.u32(), depth);
    default: throw new MsgpackError(`0x${op.toString(16)} is not a msgpack type`);
  }
}

/**
 * Reads one value starting at `offset`; gives `{ value, end }`, where `end`
 * is the offset just after it. Options: `wrapFloats` reads every float as a
 * Float64, so that writing it again gives the same bytes; `maxDepth` (256
 * unless given) is the deepest value it reads, the top value at depth 0.
 */
export function decodeAt(bytes, offset = 0, options = {}) {
  const r = new Reader(bytes, offset, options);
  const value = readValue(r, 0);
  return { value, end: r.at };
}

/** Reads `bytes`, which must hold exactly one msgpack value. */
export function decode(bytes, options = {}) {
  const { value, end } = decodeAt(bytes, 0, options);
  if (end !== bytes.length) throw new MsgpackError('bytes after the msgpack value');
  return value;
}
