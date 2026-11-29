// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// SHA-256 (FIPS 180-4) in plain JavaScript, for two jobs WebCrypto cannot
// do. A stamp search hashes the same workblock (256,000 or 768,000 bytes)
// then a different 32-byte candidate, thousands of times: here the
// workblock is hashed once into a midstate, and each try costs one 64-byte
// block. And the web client works out some hashes where it cannot wait for
// a promise (an address to show, a key to look up): `sha256` gives them at
// once.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const INITIAL = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);

const W = new Uint32Array(64);

const rotr = (x, n) => (x >>> n) | (x << (32 - n));

/** Runs the compression function on the 64-byte block at `at` of `bytes`, updating `h` in place. */
function compress(h, bytes, at) {
  for (let i = 0; i < 16; i++) {
    const j = at + i * 4;
    W[i] = (bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3];
  }
  for (let i = 16; i < 64; i++) {
    const a = W[i - 15];
    const b = W[i - 2];
    const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
    const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
  for (let i = 0; i < 64; i++) {
    const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const ch = (e & f) ^ (~e & g);
    const t1 = (k + S1 + ch + K[i] + W[i]) | 0;
    const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    k = g;
    g = f;
    f = e;
    e = (d + t1) | 0;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) | 0;
  }
  h[0] = (h[0] + a) | 0;
  h[1] = (h[1] + b) | 0;
  h[2] = (h[2] + c) | 0;
  h[3] = (h[3] + d) | 0;
  h[4] = (h[4] + e) | 0;
  h[5] = (h[5] + f) | 0;
  h[6] = (h[6] + g) | 0;
  h[7] = (h[7] + k) | 0;
}

/**
 * The state after hashing `prefix`, whose length must be a multiple of 64
 * (a workblock of 256-byte rounds is).
 */
export function midstate(prefix) {
  if (prefix.length % 64 !== 0) throw new RangeError('a midstate is taken over whole 64-byte blocks');
  const h = new Uint32Array(INITIAL);
  for (let at = 0; at < prefix.length; at += 64) compress(h, prefix, at);
  return { h, length: prefix.length };
}

/** The SHA-256 of the midstate's prefix then `suffix` (at most 55 bytes, so it ends in one block). */
export function finishShort(state, suffix) {
  if (suffix.length > 55) throw new RangeError('the suffix must fit one final block');
  const h = new Uint32Array(state.h);
  finish(h, suffix, state.length + suffix.length);
  return digestOf(h);
}

/** The SHA-256 of `bytes`, of any length, at once. */
export function sha256(bytes) {
  const whole = bytes.length - (bytes.length % 64);
  const h = new Uint32Array(INITIAL);
  for (let at = 0; at < whole; at += 64) compress(h, bytes, at);
  finish(h, bytes.subarray(whole), bytes.length);
  return digestOf(h);
}

// Pads and hashes the last `rest` (under 64 bytes) of a message `total` bytes long.
function finish(h, rest, total) {
  const tail = new Uint8Array(rest.length < 56 ? 64 : 128);
  tail.set(rest);
  tail[rest.length] = 0x80;
  const bits = total * 8;
  const hi = Math.floor(bits / 0x100000000);
  const end = tail.length;
  tail[end - 8] = (hi >>> 24) & 0xff;
  tail[end - 7] = (hi >>> 16) & 0xff;
  tail[end - 6] = (hi >>> 8) & 0xff;
  tail[end - 5] = hi & 0xff;
  tail[end - 4] = (bits >>> 24) & 0xff;
  tail[end - 3] = (bits >>> 16) & 0xff;
  tail[end - 2] = (bits >>> 8) & 0xff;
  tail[end - 1] = bits & 0xff;
  for (let at = 0; at < end; at += 64) compress(h, tail, at);
}

function digestOf(h) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = h[i] >>> 24;
    out[i * 4 + 1] = (h[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (h[i] >>> 8) & 0xff;
    out[i * 4 + 3] = h[i] & 0xff;
  }
  return out;
}
