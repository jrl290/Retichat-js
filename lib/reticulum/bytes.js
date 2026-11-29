// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Byte-string helpers. Everything in this library passes bytes as
// Uint8Array; hex is used only for display, map keys and test vectors.

const HEX = '0123456789abcdef';

/** Bytes as lowercase hex. */
export function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += HEX[bytes[i] >> 4] + HEX[bytes[i] & 15];
  }
  return out;
}

/** Hex (either case, even length) as bytes. Throws on anything else. */
export function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new TypeError('not a hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

/** The bytes of all arguments, one after another. */
export function concat(...parts) {
  let length = 0;
  for (const p of parts) length += p.length;
  const out = new Uint8Array(length);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** True when both are the same bytes. Not constant-time: never use it on a secret. */
export function equal(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Text as UTF-8 bytes. */
export function utf8(text) {
  return new TextEncoder().encode(text);
}

/** UTF-8 bytes as text, a leading U+FEFF kept; throws on bytes that are not valid UTF-8. */
export function fromUtf8(bytes) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

/** `value` (a whole number from 0 to 2^53 - 1) as `width` bytes, big-endian. */
export function uintBE(value, width) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('not a whole number');
  const out = new Uint8Array(width);
  let v = value;
  for (let i = width - 1; i >= 0; i--) {
    out[i] = v % 256;
    v = Math.floor(v / 256);
  }
  if (v !== 0) throw new RangeError(`${value} does not fit in ${width} bytes`);
  return out;
}

/** The big-endian whole number in `bytes` (at most 6 bytes, so it stays exact). */
export function readUintBE(bytes) {
  if (bytes.length > 6) throw new RangeError('too long to read exactly');
  let v = 0;
  for (const b of bytes) v = v * 256 + b;
  return v;
}

/** A copy of `bytes` that owns its own buffer. */
export function copy(bytes) {
  return new Uint8Array(bytes);
}

/** Accepts a Uint8Array, an ArrayBuffer or a view, and gives a Uint8Array. */
export function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new TypeError('expected bytes');
}

/** base64url (no padding) as bytes, as JWK writes keys. */
export function fromBase64Url(text) {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
