// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Stamps and tickets (LXMF_BEHAVIOUR.md §8): the workblock, a stamp's value,
// the search for a stamp, and the stamp a ticket stands in for.

import { concat } from '../reticulum/bytes.js';
import { hkdf, sha256, systemRandom } from '../reticulum/crypto.js';
import * as msgpack from '../reticulum/msgpack.js';
import { finishShort, midstate } from './sha256.js';
import { ReticulumError } from '../reticulum/errors.js';

/** A message stamp's workblock: 3,000 rounds of the message hash (§8.1). */
export const MESSAGE_STAMP_ROUNDS = 3000;
/** A propagation stamp's workblock: 1,000 rounds of the transient id (§8.3). */
export const PROPAGATION_STAMP_ROUNDS = 1000;
export const STAMP_LENGTH = 32;
export const TICKET_STAMP_LENGTH = 16;
const ROUND_BYTES = 256;
// The tries draw their candidates from this many random bytes at once, as
// many as getRandomValues gives in one call: a browser makes stamps about
// three times faster so than with a draw of 32 bytes for each try.
const POOL_BYTES = 65536;

/**
 * The workblock (§8.1): for each round n, 256 bytes of HKDF-SHA256 with the
 * material as input key, empty info, and as salt the SHA-256 of the
 * material then n in msgpack; the rounds joined in order. `signal` (an
 * AbortSignal) stops it at the next round, which then rejects 'cancelled'.
 */
export async function workblock(material, rounds, { signal = null } = {}) {
  const out = new Uint8Array(rounds * ROUND_BYTES);
  for (let n = 0; n < rounds; n++) {
    if (signal?.aborted) throw cancelledBy(signal);
    const salt = await sha256(concat(material, msgpack.encode(n)));
    out.set(await hkdf(material, salt, ROUND_BYTES), n * ROUND_BYTES);
  }
  return out;
}

const cancelledBy = (signal) => new ReticulumError('cancelled', String(signal.reason?.message ?? signal.reason ?? 'the stamp was cancelled'));

/** How many leading zero bits `digest` has. */
export function leadingZeroBits(digest) {
  let bits = 0;
  for (const byte of digest) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    return bits + Math.clz32(byte) - 24;
  }
  return bits;
}

/** True when `digest`, read as a 256-bit big-endian number, is at most 2^(256 − cost). */
export function digestMeetsCost(digest, cost) {
  if (cost <= 0) return true;
  const zeros = leadingZeroBits(digest);
  if (zeros >= cost) return true;
  if (zeros !== cost - 1) return false;
  // The one number 2^(256 − cost) itself: a single 1 bit, then zeros.
  const bit = cost - 1;
  if ((digest[bit >> 3] & (0x80 >> (bit & 7))) === 0) return false;
  for (let i = bit + 1; i < 256; i++) if (digest[i >> 3] & (0x80 >> (i & 7))) return false;
  return true;
}

/** The SHA-256 of the workblock then the stamp. */
export async function stampDigest(block, stamp) {
  return sha256(concat(block, stamp));
}

/** A stamp's value: the leading zero bits of the SHA-256 of the workblock then the stamp (§8.1). */
export async function stampValue(block, stamp) {
  return leadingZeroBits(await stampDigest(block, stamp));
}

/**
 * Finds a stamp of `cost` for a workblock: random 32 bytes until one is
 * good. On a thread it shares (a page, or the session's shared worker, which
 * in Chrome cannot start a worker of its own) it works in slices of about
 * `sliceMs`, looking at the clock every `yieldEvery` tries, and lets the
 * thread's other work run between them, so that work never stalls on it
 * (DESIGN_PRINCIPLES §6); in a worker of its own, which has nothing else to
 * run, `yieldEvery` may be Infinity. At cost 0 any 32 bytes do, and it gives
 * 32 zeros. `signal` (an AbortSignal) stops the search at its next yield,
 * which then rejects 'cancelled'.
 */
export async function findStamp(block, cost, options = {}) {
  if (cost <= 0) return new Uint8Array(STAMP_LENGTH);
  return findStampFrom(midstate(block), cost, options);
}

/**
 * findStamp from `state`, the SHA-256 state after the workblock (sha256.js
 * midstate): the workblock is made once, and more workers search it with
 * its state, each with random tries of its own.
 */
export async function findStampFrom(state, cost, { random = systemRandom, yieldEvery = 4096, sliceMs = 25, signal = null } = {}) {
  if (cost <= 0) return new Uint8Array(STAMP_LENGTH);
  let pool = new Uint8Array(0);
  let at = 0;
  let sliceEnds = performance.now() + sliceMs;
  for (let tries = 1; ; tries++) {
    if (at + STAMP_LENGTH > pool.length) {
      pool = random(POOL_BYTES);
      at = 0;
    }
    const candidate = pool.subarray(at, at + STAMP_LENGTH);
    at += STAMP_LENGTH;
    if (digestMeetsCost(finishShort(state, candidate), cost)) return candidate.slice();
    if (tries % yieldEvery === 0 && performance.now() >= sliceEnds) {
      await nextTurn();
      if (signal?.aborted) throw cancelledBy(signal);
      sliceEnds = performance.now() + sliceMs;
    }
  }
}

// One turn of the thread's event loop. Not a timer: nested timers wait at
// least 4 ms each, which left a search yielding every few milliseconds idle
// most of the time (about 40% of a core in Chrome's shared worker). A message
// on a channel of its own comes back at once.
function nextTurn() {
  if (typeof MessageChannel !== 'function') return new Promise((resolve) => setTimeout(resolve, 0));
  return new Promise((resolve) => {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = () => {
      port1.close();
      resolve();
    };
    port2.postMessage(null);
  });
}

/**
 * How fast stamps are made here: tries a second, counted over about `ms`
 * of tries on `block`, as findStamp makes them. A stamp of cost c takes 2^c
 * tries on average (§8.1).
 */
export function triesPerSecond(block, { ms = 300, random = systemRandom } = {}) {
  const state = midstate(block);
  let tries = 0;
  const start = performance.now();
  let elapsed = 0;
  while (elapsed < ms) {
    const pool = random(POOL_BYTES);
    for (let at = 0; at + STAMP_LENGTH <= pool.length; at += STAMP_LENGTH) finishShort(state, pool.subarray(at, at + STAMP_LENGTH));
    tries += Math.floor(pool.length / STAMP_LENGTH);
    elapsed = performance.now() - start;
  }
  return tries / (elapsed / 1000);
}

/** The stamp a ticket stands in for (§8.2): the first 16 bytes of the SHA-256 of the ticket then the message hash. */
export async function ticketStamp(ticket, messageHash) {
  return (await sha256(concat(ticket, messageHash))).slice(0, TICKET_STAMP_LENGTH);
}
