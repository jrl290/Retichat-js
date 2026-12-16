// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Stamps (RETICULUM_BEHAVIOUR.md §13): the proof of work that nodes of
// Reticulum 1.6.2 ask of announces, path requests and link requests. The
// browser makes one stamp for each destination of its own and carries it on
// every announce of that destination (§13.2), makes one for each path request
// it sends (§13.4), takes a good stamp off the app data of an announce it
// receives, and grinds a link request's key when the destination named a link
// cost (§13.3). It checks no stamp of what it receives (§13.5).

import { concat, equal, toHex } from './bytes.js';
import { systemClock } from './clock.js';
import { Ed25519Pair, X25519Pair, systemRandom, x25519PublicKeys } from './crypto.js';
import { ReticulumError } from './errors.js';
import { IV, compress, padded, readBlock, rounds, sha256Sync } from './sha256.js';
import { COUNTER_WORD, searchSlice } from './stamp_search.js';

/** The cost of the stamps the browser makes for its own announces (§13.2). */
export const ANNOUNCE_STAMP_COST = 25;
/** What the stamp of a received announce must be worth to come off its app data (§13.2). */
export const ANNOUNCE_STAMP_REQUIRED = 23.5;
/** What a node of 1.6.2 requires of a path request's stamp, and what the browser makes its own worth (§13.4). */
export const PATH_REQUEST_STAMP_COST = 15.8;
/** The length of an announce's stamp, and of a path request's (§13.2, §13.4). */
export const ANNOUNCE_STAMP_LENGTH = 14;
/** The length of the stamp extension at the end of an announce's app data (§13.2). */
export const STAMP_EXTENSION_LENGTH = 18;
/** How long a link request's key is searched for before the attempt fails (§13.3). */
export const LINK_KEY_SEARCH_SECONDS = 15;
/** The largest cost, 100 bits, in fixed point (§13.1). */
export const MAX_FIXED_POINT = 25600;

/** How long a search works before it lets the event loop run (§13.2: in slices that yield). */
const SLICE_SECONDS = 0.03;

// ---- costs, targets and worth (§13.1) ---------------------------------------

/** A cost's fixed-point form p (§13.1): the cost in 256ths of a bit, rounded half up. A cost above 100 counts as 100. */
export function fixedPointOf(cost) {
  if (typeof cost !== 'number' || !(cost >= 0)) throw new RangeError(`a stamp cost is a number of bits, 0 or more, not ${cost}`);
  return Math.min(MAX_FIXED_POINT, Math.floor(cost * 256 + 0.5));
}

function checkFixedPoint(p) {
  if (!Number.isInteger(p) || p < 0 || p > MAX_FIXED_POINT) throw new RangeError(`a fixed-point cost is a whole number from 0 to ${MAX_FIXED_POINT}, not ${p}`);
}

const table = new Map();

/**
 * T[f] of §13.1, for f from 0 to 255: the largest whole number m with
 * m^256 ≤ 2^(8448 + f), which is 2^(33 + f/256) rounded down. It is found by
 * bisection in BigInt, so it does not depend on how a browser rounds
 * floating point, and kept once found.
 */
export function stampTableEntry(f) {
  if (!Number.isInteger(f) || f < 0 || f > 255) throw new RangeError(`the stamp table has entries 0 to 255, not ${f}`);
  let m = table.get(f);
  if (m === undefined) {
    const bound = 1n << BigInt(8448 + f);
    let low = 1n << 33n; // low^256 is 2^8448, never above the bound
    let high = 1n << 34n; // high^256 is 2^8704, always above it
    while (high - low > 1n) {
      const middle = (low + high) >> 1n;
      if (middle ** 256n <= bound) low = middle;
      else high = middle;
    }
    m = low;
    table.set(f, m);
  }
  return m;
}

const targets = new Map();

/**
 * The target of the fixed-point cost `p` (§13.1), as a BigInt: with
 * 65536 − p = 256i + f, it is T[f] × 2^i / 2^33, rounded down. A stamp is
 * worth the cost when its product is at most this. A cost of 0 has the
 * target 2^256, which every product is under.
 */
export function targetOf(p) {
  checkFixedPoint(p);
  let target = targets.get(p);
  if (target === undefined) {
    const rest = 65536 - p;
    target = (stampTableEntry(rest & 255) << BigInt(rest >> 8)) >> 33n;
    targets.set(p, target);
  }
  return target;
}

/** A stamp's product (§13.1): SHA-256 of the material, then the stamp. */
export function productOf(material, stamp) {
  return sha256Sync(concat(material, stamp));
}

function numberOf(bytes) {
  return BigInt(`0x${toHex(bytes)}`);
}

function worthFixed(material, stamp, p) {
  return numberOf(productOf(material, stamp)) <= targetOf(p);
}

/** True when `stamp` is worth `cost` (in bits) over `material`: its product is at most the cost's target (§13.1). */
export function isWorth(material, stamp, cost) {
  return worthFixed(material, stamp, fixedPointOf(cost));
}

// ---- announce stamps (§13.2) ------------------------------------------------

/** What an announce stamp is made over (§13.2): the destination hash, its public key and its name hash, 90 bytes. */
export function announceStampMaterial(destinationHash, publicKey, nameHash) {
  return concat(destinationHash, publicKey, nameHash);
}

/**
 * The 18 bytes that carry `stamp` at the end of an announce's app data
 * (§13.2): c1, the flags (00), the 14-byte stamp, then the fixed-point form
 * of the link cost the destination asks, low byte first. The browser's own
 * announces ask none (`linkCost` 0).
 */
export function stampExtension(stamp, linkCost = 0) {
  if (!(stamp instanceof Uint8Array) || stamp.length !== ANNOUNCE_STAMP_LENGTH) throw new TypeError(`an announce stamp is ${ANNOUNCE_STAMP_LENGTH} bytes`);
  const p = fixedPointOf(linkCost);
  const out = new Uint8Array(STAMP_EXTENSION_LENGTH);
  out[0] = 0xc1;
  out.set(stamp, 2);
  out[16] = p & 0xff;
  out[17] = p >> 8;
  return out;
}

/**
 * What may be a stamp extension at the end of `appData` (§13.2): its last 18
 * bytes, when they start with c1, have the top bit of their last byte clear,
 * and name a link cost of at most 100. Gives `{ stamp, linkCost, rest }`
 * (`linkCost` in bits; `rest` is the app data before them, or null when
 * nothing is left), or null. Its stamp decides whether it is one
 * (`takeStampOff`).
 */
export function readStampExtension(appData) {
  if (!appData || appData.length < STAMP_EXTENSION_LENGTH) return null;
  const at = appData.length - STAMP_EXTENSION_LENGTH;
  if (appData[at] !== 0xc1 || appData[at + 17] & 0x80) return null;
  const p = appData[at + 16] | (appData[at + 17] << 8);
  if (p > MAX_FIXED_POINT) return null;
  return {
    stamp: appData.slice(at + 2, at + 16),
    linkCost: p / 256,
    rest: at > 0 ? appData.slice(0, at) : null,
  };
}

/**
 * The app data of a received announce, read for a stamp (§13.2). When it
 * ends in an extension whose stamp is worth 23.5 over the announce's
 * `material`, the extension comes off and the link cost it names is given.
 * Otherwise the app data stays as received and no link cost is given.
 * Gives `{ appData, linkCost }`, `linkCost` in bits or null.
 */
export function takeStampOff(appData, material) {
  const extension = readStampExtension(appData);
  if (extension && worthFixed(material, extension.stamp, fixedPointOf(ANNOUNCE_STAMP_REQUIRED))) {
    return { appData: extension.rest, linkCost: extension.linkCost };
  }
  return { appData, linkCost: null };
}

// ---- searching ------------------------------------------------------------------

const now = typeof globalThis.performance?.now === 'function' ? () => globalThis.performance.now() / 1000 : () => Date.now() / 1000;

/**
 * Resolves in a task of its own, after the tasks already queued. A message,
 * not setTimeout(0), which browsers stretch to 4 ms once timeouts
 * nest five deep (more than a tenth of a slice); and not scheduler.yield(),
 * whose continuation runs ahead of the tasks already waiting.
 */
function nextTask() {
  if (typeof MessageChannel !== 'function') return new Promise((resolve) => setTimeout(resolve, 0));
  return new Promise((resolve) => {
    const channel = new MessageChannel();
    channel.port1.onmessage = () => {
      channel.port1.close();
      resolve();
    };
    channel.port2.postMessage(null);
  });
}

// A search's candidates differ only in four bytes of the stamp, a counter. An
// announce's material starts with a whole block of SHA-256, so the state
// after it is worked out once (`start`); a path request's is shorter than a
// block. The last block holds the rest of the material, the stamp from byte
// `at` on, and the padding; the counter is its word COUNTER_WORD. The rounds
// before that word are the same for every value of the counter, so they run
// once for each draw of the stamp's bytes (`mid`). A candidate then costs the
// rest of one compression, which searchSlice (stamp_search.js) runs with
// every round written out.

/** Every value of the 32-bit counter is tried before new stamp bytes are drawn. */
const COUNTER_VALUES = 2 ** 32;
/**
 * Candidates tried between looks at the clock. The first 256 of a process
 * took about 5 ms on an M1 under Node 26, before the loop was compiled, and
 * 0.05 ms after: with many more between looks, a page's first search would
 * run well past its slice on a phone.
 */
const TRIES_BETWEEN_LOOKS = 256;

function prepareSearch(material, target, random) {
  const start = IV.slice();
  const w = new Int32Array(64);
  const at = material.length % 64;
  if (at < material.length) {
    readBlock(material, 0, w);
    compress(start, w);
  }
  return {
    random,
    at,
    block: padded(concat(material.subarray(material.length - at), new Uint8Array(ANNOUNCE_STAMP_LENGTH)), material.length + ANNOUNCE_STAMP_LENGTH),
    start,
    w,
    mid: new Int32Array(8),
    // A product at most the target has a first word at most the target's.
    top: Number(target >> 224n),
    counter: 0,
    used: COUNTER_VALUES,
    found: false,
    hit: 0,
    tries: 0,
  };
}

/** Draws the stamp's bytes and runs the rounds before the counter's word for them. */
function newStampBytes(job) {
  job.block.set(job.random(ANNOUNCE_STAMP_LENGTH), job.at);
  readBlock(job.block, 0, job.w);
  job.counter = job.w[COUNTER_WORD];
  job.used = 0;
  job.mid.set(job.start);
  rounds(job.mid, job.w, 0, COUNTER_WORD);
}

/**
 * Tries candidates until one's product has a first word at most the
 * target's (gives true, `job.hit` names it), or until `until` passes (gives
 * false).
 */
function runSlice(job, until) {
  while (now() < until) {
    if (job.used === COUNTER_VALUES) newStampBytes(job);
    job.found = false;
    const tries = searchSlice(job.w, job.mid, job.start[0], job.top, job, Math.min(TRIES_BETWEEN_LOOKS, COUNTER_VALUES - job.used));
    job.used += tries;
    job.tries += tries;
    if (job.found) return true;
  }
  return false;
}

/** The stamp `job.hit` names. */
function stampOfHit(job) {
  const stamp = job.block.slice(job.at, job.at + ANNOUNCE_STAMP_LENGTH);
  new DataView(stamp.buffer).setInt32(4 * COUNTER_WORD - job.at, job.hit);
  return stamp;
}

/** The search that searchAnnounceStamp and searchPathRequestStamp share: a stamp worth `cost` over `material`. */
async function searchStamp(material, cost, { signal = null, onProgress = null, sliceSeconds = SLICE_SECONDS, random = systemRandom }) {
  const p = fixedPointOf(cost);
  const target = targetOf(p);
  const expected = 2 ** (p / 256);
  const job = prepareSearch(material, target, random);
  for (;;) {
    if (signal?.aborted) throw new ReticulumError('cancelled', 'the stamp search was cancelled');
    const until = now() + sliceSeconds;
    while (runSlice(job, until)) {
      const stamp = stampOfHit(job);
      if (numberOf(productOf(material, stamp)) <= target) {
        onProgress?.({ tries: job.tries, expected });
        return { stamp, tries: job.tries };
      }
    }
    onProgress?.({ tries: job.tries, expected });
    await nextTask();
  }
}

/**
 * Searches for an announce stamp worth `cost` (in bits, 25 unless given)
 * over `material`, the 90 bytes of announceStampMaterial (§13.1, §13.2). It
 * runs on this thread in slices of about `sliceSeconds` and lets the event
 * loop run between them, so it needs no worker. After each slice it calls
 * `onProgress({ tries, expected })`, where `expected` is the average number
 * of tries for the cost. Aborting `signal` stops it with ReticulumError
 * 'cancelled'. Gives `{ stamp, tries }`.
 */
export async function searchAnnounceStamp(material, { cost = ANNOUNCE_STAMP_COST, ...options } = {}) {
  if (!(material instanceof Uint8Array) || material.length !== 90) throw new TypeError('an announce stamp is made over 90 bytes: the destination hash, public key and name hash');
  return searchStamp(material, cost, options);
}

/**
 * Searches for the stamp of a path request, worth 15.8 unless `cost` says
 * otherwise, over the hash of the destination wanted and the request's tag,
 * 16 bytes each (§13.4). Its other options and what it gives are
 * searchAnnounceStamp's. It lets the event loop run before it starts too:
 * most of these searches end within their first slice, so a row of them would
 * otherwise never yield.
 */
export async function searchPathRequestStamp(destinationHash, tag, { cost = PATH_REQUEST_STAMP_COST, ...options } = {}) {
  const material = concat(destinationHash, tag);
  if (material.length !== 32) throw new TypeError('a path request stamp is made over 32 bytes: the hash of the destination wanted and the tag');
  await nextTask();
  return searchStamp(material, cost, options);
}

// ---- link request stamps (§13.3) -----------------------------------------------

/**
 * The key pairs of a link request to `destinationHash` whose X25519 key is
 * worth `cost` (§13.3): the Ed25519 pair first, then X25519 pairs until one's
 * public key is worth the cost over the destination hash and the Ed25519
 * public key. Candidates are worked out `batch` at a time and checked in the
 * order drawn. It lets the event loop run between slices of about 30 ms, and
 * gives up after `limitSeconds` of `clock` (ReticulumError 'timeout') or
 * when `signal` is aborted ('cancelled'). Gives `{ ed25519, x25519, tries }`.
 */
export async function groundLinkKeys({ destinationHash, cost, random = systemRandom, clock = systemClock, signal = null, limitSeconds = LINK_KEY_SEARCH_SECONDS, batch = 16 }) {
  const p = fixedPointOf(cost);
  const started = clock.now();
  const cancelled = () => new ReticulumError('cancelled', 'the link was closed while its key was searched for');
  if (signal?.aborted) throw cancelled();
  const ed25519 = await Ed25519Pair.fromSeed(random(32));
  const material = concat(destinationHash, ed25519.publicKey);
  let tries = 0;
  let until = now() + SLICE_SECONDS;
  for (;;) {
    if (signal?.aborted) throw cancelled();
    if (clock.now() - started >= limitSeconds) {
      throw new ReticulumError('timeout', `no link key worth the destination's link cost of ${p / 256} was found in ${limitSeconds} s (${tries} tried)`);
    }
    const privateKeys = Array.from({ length: batch }, () => random(32));
    const publicKeys = await x25519PublicKeys(privateKeys);
    for (let i = 0; i < batch; i++) {
      tries++;
      if (!worthFixed(material, publicKeys[i], p)) continue;
      const x25519 = await X25519Pair.fromPrivate(privateKeys[i]);
      if (!equal(x25519.publicKey, publicKeys[i])) throw new Error('an X25519 key pair came out different the second time');
      return { ed25519, x25519, tries };
    }
    if (now() >= until) {
      await nextTask();
      until = now() + SLICE_SECONDS;
    }
  }
}
