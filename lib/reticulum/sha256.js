// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// SHA-256 (FIPS 180-4) in plain JavaScript, synchronous. Only the stamps of
// RETICULUM_BEHAVIOUR.md §13 use it: a stamp search hashes tens of millions
// of candidates that share all but their last block, so it keeps the state
// after the shared blocks and runs one compression per candidate. WebCrypto's
// digest answers through a promise and starts every message from its first
// block. Everything else hashes with WebCrypto (crypto.js).

/** The round constants (FIPS 180-4 §4.2.2). */
export const K = Int32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** The initial hash value (FIPS 180-4 §5.3.3). */
export const IV = Int32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);

/** Reads the 16 big-endian words of the 64-byte block of `bytes` at `at` into w[0..15]. */
export function readBlock(bytes, at, w) {
  for (let t = 0; t < 16; t++) {
    const i = at + 4 * t;
    w[t] = (bytes[i] << 24) | (bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3];
  }
}

/**
 * Rounds `from` to `to` − 1 of a compression (FIPS 180-4 §6.2.2), run in
 * place on the eight working variables in `v`, with the schedule `w`.
 */
export function rounds(v, w, from, to) {
  let a = v[0];
  let b = v[1];
  let c = v[2];
  let d = v[3];
  let e = v[4];
  let f = v[5];
  let g = v[6];
  let h = v[7];
  for (let t = from; t < to; t++) {
    const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[t] + w[t]) | 0;
    const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g;
    g = f;
    f = e;
    e = (d + t1) | 0;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) | 0;
  }
  v[0] = a;
  v[1] = b;
  v[2] = c;
  v[3] = d;
  v[4] = e;
  v[5] = f;
  v[6] = g;
  v[7] = h;
}

/**
 * One compression (FIPS 180-4 §6.2.2): expands the schedule from w[0..15]
 * into w[16..63] and adds the 64 rounds to `state`, eight words.
 */
export function compress(state, w) {
  for (let t = 16; t < 64; t++) {
    const x = w[t - 15];
    const y = w[t - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    w[t] = (s1 + w[t - 7] + s0 + w[t - 16]) | 0;
  }
  const v = state.slice();
  rounds(v, w, 0, 64);
  for (let i = 0; i < 8; i++) state[i] = (state[i] + v[i]) | 0;
}

/** The 32-byte digest held by `state`, big-endian. */
export function digestOf(state) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const v = state[i];
    out[4 * i] = v >>> 24;
    out[4 * i + 1] = v >>> 16;
    out[4 * i + 2] = v >>> 8;
    out[4 * i + 3] = v;
  }
  return out;
}

/**
 * The last block or two of a message of `length` bytes whose final
 * `tail` bytes (fewer than 64) are given: the tail, the 0x80 byte, zeros,
 * and the length in bits as 64 bits big-endian (FIPS 180-4 §5.1.1).
 */
export function padded(tail, length) {
  const out = new Uint8Array(tail.length < 56 ? 64 : 128);
  out.set(tail);
  out[tail.length] = 0x80;
  const bits = length * 8;
  const view = new DataView(out.buffer);
  view.setUint32(out.length - 8, Math.floor(bits / 0x100000000));
  view.setUint32(out.length - 4, bits >>> 0);
  return out;
}

/** SHA-256 of `bytes`, 32 bytes. */
export function sha256Sync(bytes) {
  const state = IV.slice();
  const w = new Int32Array(64);
  const whole = bytes.length - (bytes.length % 64);
  for (let at = 0; at < whole; at += 64) {
    readBlock(bytes, at, w);
    compress(state, w);
  }
  const last = padded(bytes.subarray(whole), bytes.length);
  for (let at = 0; at < last.length; at += 64) {
    readBlock(last, at, w);
    compress(state, w);
  }
  return digestOf(state);
}
