// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Resources (RETICULUM_BEHAVIOUR.md §10): data too large for one packet,
// encrypted once as a stream, cut into parts, advertised, asked for window
// by window, and proved as a whole.
//
//   OutgoingResource   the sender's side of one Resource
//   IncomingResource   the receiver's side of one Resource (one segment)
//   IncomingTransfer   what the receiver takes: one Resource, or the
//                      segments of a split one put together (§10.8)

import { concat, equal, toHex } from './bytes.js';
import { sha256, truncatedHash } from './crypto.js';
import { Emitter } from './emitter.js';
import { ReticulumError } from './errors.js';
import * as msgpack from './msgpack.js';
import { Context, LINK_MDU } from './packet.js';
import { ProgressWatch } from './watch.js';

export const ResourceFlag = Object.freeze({
  ENCRYPTED: 0x01,
  COMPRESSED: 0x02,
  SPLIT: 0x04,
  REQUEST: 0x08,
  RESPONSE: 0x10,
  METADATA: 0x20,
});

/** A part: the link's MTU minus 35 minus 1 (§10.1). */
export const PART_SIZE = 464;
export const MAP_HASH_LENGTH = 4;
/** Map hashes in one advertisement or hashmap update (§10.1). */
export const HASHMAP_BLOCK = 74;
/** The largest segment of data (§10.1). */
export const MAX_SEGMENT = 1048575;
/** The largest advertised transfer (§10.1). */
export const MAX_ADVERTISED = 3 * MAX_SEGMENT;
/** A new map hash may not repeat any of the previous this many (§10.2). */
export const MAP_HASH_GUARD = 224;
/** The most data a decompressed Resource may grow to (§10.10). */
export const MAX_DECOMPRESSED = 64 * 1024 * 1024;

const WINDOW_START = 4;
const WINDOW_FLOOR = 2;
const WINDOW_CEILING = 10;
const WINDOW_CEILING_FAST = 75;
const WINDOW_CEILING_VERY_SLOW = 4;
const WINDOW_GAP = 3;
const RATE_FAST = 6250; // bytes a second (50 kbit/s)
const RATE_VERY_SLOW = 250;
const FAST_ROUNDS_FOR_CEILING = 4;
const VERY_SLOW_ROUNDS_FOR_CEILING = 2;

const RECEIVER_RETRIES = 16;

/**
 * The receiver's window (§10.4): how many parts in a row a request looks at,
 * kept between a floor and a ceiling. Only the window carries over from the
 * previous Resource on the link; the floor, the ceiling and the counts of
 * fast and very slow rounds start afresh for every Resource.
 */
export class ReceiveWindow {
  constructor(start = WINDOW_START) {
    this.window = start;
    this.floor = WINDOW_FLOOR;
    this.ceiling = WINDOW_CEILING;
    this.fastRounds = 0;
    this.verySlowRounds = 0;
  }

  /** One measure of a round's rate, in bytes a second: above 6,250 adds a fast round. */
  measure(rate) {
    if (rate > RATE_FAST) {
      this.fastRounds++;
      if (this.fastRounds === FAST_ROUNDS_FOR_CEILING) this.ceiling = WINDOW_CEILING_FAST;
    }
  }

  /** The second measure, when every part named has come: below 250 with no fast round adds a very slow round. */
  measureRound(rate) {
    this.measure(rate);
    if (rate < RATE_VERY_SLOW && this.fastRounds === 0) {
      this.verySlowRounds++;
      if (this.verySlowRounds === VERY_SLOW_ROUNDS_FOR_CEILING) this.ceiling = WINDOW_CEILING_VERY_SLOW;
    }
  }

  /** Every part asked for has come. */
  grow() {
    if (this.window < this.ceiling) this.window++;
    if (this.window - this.floor > WINDOW_GAP) this.floor++;
  }

  /** Parts did not come in time. */
  shrink() {
    if (this.window > this.floor) {
      this.window--;
      if (this.ceiling > this.floor) {
        this.ceiling--;
        if (this.ceiling - this.window > WINDOW_GAP) this.ceiling--;
      }
    }
  }
}
const ADVERTISEMENT_RETRIES = 4;
const PROOF_WAITS = 3;

// ---- the advertisement (§10.3) -------------------------------------------

/** The plaintext of an advertisement, its keys in the order of §10.3. */
export function encodeAdvertisement(ad) {
  return msgpack.encode(
    new Map([
      ['t', ad.transferSize],
      ['d', ad.dataSize],
      ['n', ad.partCount],
      ['h', ad.hash],
      ['r', ad.randomHash],
      ['o', ad.originalHash],
      ['i', ad.segment],
      ['l', ad.segments],
      ['q', ad.requestId],
      ['f', ad.flags],
      ['m', ad.hashmap],
    ]),
  );
}

const isWhole = (v) => Number.isSafeInteger(v) && v >= 0;
const isBytes = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);

const ADVERTISEMENT_KEYS = ['t', 'd', 'n', 'h', 'r', 'o', 'i', 'l', 'q', 'f', 'm'];

/**
 * Reads an advertisement's plaintext (§10.3). Gives null when it is not a
 * msgpack map holding all eleven keys, each of its kind (`q` may be nil).
 */
export function decodeAdvertisement(plaintext) {
  let map;
  try {
    map = msgpack.decode(plaintext);
  } catch {
    return null;
  }
  if (!(map instanceof Map) || !ADVERTISEMENT_KEYS.every((k) => map.has(k))) return null;
  const ad = {
    transferSize: map.get('t'),
    dataSize: map.get('d'),
    partCount: map.get('n'),
    hash: map.get('h'),
    randomHash: map.get('r'),
    originalHash: map.get('o'),
    segment: map.get('i'),
    segments: map.get('l'),
    requestId: map.get('q') ?? null,
    flags: map.get('f'),
    hashmap: map.get('m'),
  };
  for (const v of [ad.transferSize, ad.dataSize, ad.partCount, ad.segment, ad.segments, ad.flags]) if (!isWhole(v)) return null;
  if (!isBytes(ad.hash, 32) || !isBytes(ad.randomHash, MAP_HASH_LENGTH) || !isBytes(ad.originalHash, 32) || !isBytes(ad.hashmap)) return null;
  if (ad.hashmap.length % MAP_HASH_LENGTH !== 0) return null;
  if (ad.requestId !== null && !isBytes(ad.requestId)) return null;
  return ad;
}

/** The number of parts the receiver works out itself: t divided by 464, rounded up (§10.3). */
export function partCountOf(transferSize) {
  return Math.ceil(transferSize / PART_SIZE);
}

async function mapHashOf(part, randomHash) {
  return (await sha256(concat(part, randomHash))).slice(0, MAP_HASH_LENGTH);
}

function fourBytesKey(b) {
  return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
}

// ---- the sender ------------------------------------------------------------

/**
 * One Resource being sent on a link. Made by `Link.sendResource()`, and by
 * requests and responses too long for a packet (§10.9). `done` settles when
 * the receiver has proved it, or fails with a ReticulumError: cancelled,
 * rejected, timeout, closed.
 */
export class OutgoingResource extends Emitter {
  // `split` ({ segment, segments, originalHash, totalSize }) is for tests that
  // play a stock sender: the browser itself never sends a split Resource.
  constructor(link, data, { kind = 'data', requestId = null, advertisementWait = null, split = null } = {}) {
    super();
    if (data.length > MAX_SEGMENT) throw new ReticulumError('too-long', `the browser sends at most ${MAX_SEGMENT} bytes as one Resource (§10.8)`);
    this.link = link;
    this.data = data;
    this.kind = kind; // data, request, response
    this.requestId = requestId;
    this.advertisementWait = advertisementWait;
    this.split = split;
    this.state = 'preparing'; // preparing, advertised, transferring, awaiting-proof, complete, failed
    this.hash = null;
    this.hashHex = null;
    this.size = data.length;
    this.partsSent = 0;
    this._sentOnce = null;
    this._advertisements = 0;
    this._proofWaits = 0;
    this._cursor = 0;
    this._timer = null;
    this._watch = null;
    this.done = new Promise((resolve, reject) => {
      this._resolve = resolve;
      this._reject = reject;
    });
    this.done.catch(() => {});
  }

  get flags() {
    let f = ResourceFlag.ENCRYPTED;
    if (this.split) f |= ResourceFlag.SPLIT;
    if (this.kind === 'request') f |= ResourceFlag.REQUEST;
    if (this.kind === 'response') f |= ResourceFlag.RESPONSE;
    return f;
  }

  // §10.2: the prefix, the stream, the parts, the random hash and the map
  // hashes, made again with a new random hash when a map hash repeats one of
  // the previous 224.
  async _prepare() {
    const ep = this.link.endpoint;
    const prefix = ep.random(4);
    this.stream = await this.link._key.seal(concat(prefix, this.data), ep.random(16));
    this.parts = [];
    for (let at = 0; at < this.stream.length; at += PART_SIZE) this.parts.push(this.stream.subarray(at, at + PART_SIZE));
    for (;;) {
      this.randomHash = ep.random(MAP_HASH_LENGTH);
      this.mapHashes = [];
      const recent = new Map();
      let repeated = false;
      for (let i = 0; i < this.parts.length; i++) {
        const mh = await mapHashOf(this.parts[i], this.randomHash);
        const key = fourBytesKey(mh);
        const seen = recent.get(key);
        if (seen !== undefined && i - seen <= MAP_HASH_GUARD) {
          repeated = true;
          break;
        }
        recent.set(key, i);
        this.mapHashes.push(mh);
      }
      if (!repeated) break;
    }
    this.hash = await sha256(concat(this.data, this.randomHash));
    this.hashHex = toHex(this.hash);
    this.expectedProof = await sha256(concat(this.data, this.hash));
    this._sentOnce = new Uint8Array(this.parts.length);
  }

  /** The advertisement's plaintext (§10.3). */
  advertisement() {
    const split = this.split;
    return encodeAdvertisement({
      transferSize: this.stream.length,
      dataSize: split ? split.totalSize : this.data.length,
      partCount: this.parts.length,
      hash: this.hash,
      randomHash: this.randomHash,
      originalHash: split && split.originalHash ? split.originalHash : this.hash,
      segment: split ? split.segment : 1,
      segments: split ? split.segments : 1,
      requestId: this.requestId,
      flags: this.flags,
      hashmap: concat(...this.mapHashes.slice(0, HASHMAP_BLOCK)),
    });
  }

  // Prepares and advertises; runs in the endpoint's order.
  async _start() {
    await this._prepare();
    if (this.link.state === 'closed') return this._fail('closed', 'the link closed');
    this.link._outgoing.set(this.hashHex, this);
    await this._advertise();
    // NEVER REMOVE EVER: on a fast connection, a transfer silent for more than 5 s is logged (RETICULUM_BEHAVIOUR.md §2.7).
    this._watch = new ProgressWatch(this.link.endpoint, 'an outgoing Resource', { link: this.link.idHex, resource: this.hashHex });
  }

  // The first advertisement fails the send at once when the interface refuses
  // it; one sent again on a timer is quiet (§10.10).
  async _advertise({ quiet = false } = {}) {
    await this.link._sendEncrypted(Context.RESOURCE_ADVERTISEMENT, this.advertisement(), null, { quiet });
    this.state = 'advertised';
    const rtt = this.link.rtt ?? 0;
    const wait = this.advertisementWait !== null ? this.advertisementWait : 6 * rtt + 1;
    this._arm(wait, () => this._advertisementTimedOut());
  }

  _arm(seconds, fn) {
    if (this._timer) this._timer.cancel();
    this._timer = this.link.endpoint._after(seconds, 'a Resource timer', fn);
  }

  async _advertisementTimedOut() {
    if (this.state !== 'advertised') return;
    if (this._advertisements >= ADVERTISEMENT_RETRIES) return this._cancel('timeout', 'no request for parts came');
    this._advertisements++;
    await this._advertise({ quiet: true }); // a re-advertisement is not progress (§10.10)
  }

  async _transferTimedOut() {
    if (this.state !== 'transferring') return;
    return this._cancel('timeout', 'the receiver stopped asking for parts');
  }

  async _proofTimedOut() {
    if (this.state !== 'awaiting-proof') return;
    if (this._proofWaits >= PROOF_WAITS) return this._cancel('timeout', 'no proof came');
    this._proofWaits++;
    this._arm(3 * (this.link.rtt ?? 0) + 10, () => this._proofTimedOut());
  }

  _findPart(mapHash) {
    // Map hashes repeat no other within 224 parts, and a receiver asks only
    // within its window from its first missing part, so the search starts
    // where the last request's first part was.
    const end = Math.min(this.parts.length, this._cursor + MAP_HASH_GUARD + 1);
    for (let i = this._cursor; i < end; i++) if (equal(this.mapHashes[i], mapHash)) return i;
    return -1;
  }

  // §10.4: a request for parts.
  async _onPartRequest(plaintext) {
    if (this.state === 'complete' || this.state === 'failed' || this.state === 'preparing') return;
    const more = plaintext[0] === 0xff;
    let at = 1;
    let lastKnown = null;
    if (more) {
      lastKnown = plaintext.subarray(1, 1 + MAP_HASH_LENGTH);
      at += MAP_HASH_LENGTH;
    }
    at += 32; // the Resource hash, matched by the link
    const wanted = [];
    for (; at + MAP_HASH_LENGTH <= plaintext.length; at += MAP_HASH_LENGTH) wanted.push(plaintext.subarray(at, at + MAP_HASH_LENGTH));
    this.state = 'transferring';
    this._advertisements = 0;
    this._proofWaits = 0;
    let first = true;
    for (const mh of wanted) {
      const i = this._findPart(mh);
      if (i < 0) continue;
      if (first) {
        this._cursor = i;
        first = false;
      }
      await this.link._sendPlain(Context.RESOURCE_PART, this.parts[i], { quiet: true });
      if (!this._sentOnce[i]) {
        this._sentOnce[i] = 1;
        this.partsSent++;
      }
    }
    if (more) {
      // The last known map hash must end a block of 74; the next block goes
      // as a hashmap update.
      let block = -1;
      for (let end = HASHMAP_BLOCK; end <= this.parts.length; end += HASHMAP_BLOCK) {
        if (end - 1 >= this._cursor && equal(this.mapHashes[end - 1], lastKnown)) {
          block = end / HASHMAP_BLOCK;
          break;
        }
      }
      if (block < 0) {
        for (let end = HASHMAP_BLOCK; end <= this.parts.length; end += HASHMAP_BLOCK) {
          if (equal(this.mapHashes[end - 1], lastKnown)) {
            block = end / HASHMAP_BLOCK;
            break;
          }
        }
      }
      if (block < 0) return this._cancel('invalid', 'a hashmap update was asked for after a map hash that ends no block');
      const hashes = concat(...this.mapHashes.slice(block * HASHMAP_BLOCK, (block + 1) * HASHMAP_BLOCK));
      await this.link._sendEncrypted(Context.RESOURCE_HASHMAP_UPDATE, concat(this.hash, msgpack.encode([block, hashes])), null, { quiet: true });
    }
    if (this._watch) this._watch.progress();
    this.emit('progress', { sent: this.partsSent, total: this.parts.length });
    const rtt = this.link.rtt ?? 0;
    if (this.partsSent === this.parts.length) {
      this.state = 'awaiting-proof';
      this._arm(3 * rtt + 10, () => this._proofTimedOut());
    } else {
      this._arm(6 * rtt * 16 + 10 + 68, () => this._transferTimedOut());
    }
  }

  // §10.6: the proof is the Resource hash, then the expected proof.
  _onProof(data) {
    if (this.state === 'complete' || this.state === 'failed') return;
    if (data.length !== 64 || !equal(data.subarray(0, 32), this.hash) || !equal(data.subarray(32, 64), this.expectedProof)) return;
    this.state = 'complete';
    this._end();
    this.emit('complete', this);
    this._resolve(this);
  }

  _onRejected() {
    this._fail('rejected', 'the receiver refused the Resource or gave up');
  }

  /** Gives up on the Resource; the receiver is told (§10.7). */
  cancel() {
    return this.link.endpoint.run(() => this._cancel('cancelled', 'cancelled by the sender'));
  }

  async _cancel(code, message) {
    if (this.state === 'complete' || this.state === 'failed') return;
    if (this.hash && this.link.state !== 'closed') {
      try {
        await this.link._sendEncrypted(Context.RESOURCE_CANCEL, this.hash);
      } catch (error) {
        this.link.endpoint.log('warn', 'the cancel of a Resource could not be sent', { error: String(error) });
      }
    }
    this._fail(code, message);
  }

  _end() {
    if (this._timer) this._timer.cancel();
    this._timer = null;
    if (this._watch) this._watch.stop();
    if (this.hashHex) this.link._outgoing.delete(this.hashHex);
  }

  _fail(code, message) {
    if (this.state === 'complete' || this.state === 'failed') return;
    this.state = 'failed';
    this._end();
    const error = new ReticulumError(code, message);
    this.emit('failed', error);
    this._reject(error);
  }
}

// ---- the receiver ----------------------------------------------------------

/**
 * What the receiver takes: one Resource, or a split Resource whose segments
 * are put together in order (§10.8). `done` settles with the data, or fails
 * with a ReticulumError.
 */
export class IncomingTransfer extends Emitter {
  constructor(link, ad, kind, request) {
    super();
    this.link = link;
    this.kind = kind; // data, request, response
    this.request = request; // the PendingRequest a response answers
    this.originalHash = ad.originalHash;
    this.originalHashHex = toHex(ad.originalHash);
    this.requestId = ad.requestId;
    this.size = ad.dataSize;
    this.segments = ad.segments;
    this.flags = ad.flags;
    this.received = 0;
    this.nextSegment = 1;
    this.state = 'receiving'; // receiving, between-segments, complete, failed
    this.current = null;
    this._chunks = [];
    // NEVER REMOVE EVER: on a fast connection, a transfer silent for more than 5 s is logged (RETICULUM_BEHAVIOUR.md §2.7).
    this._watch = new ProgressWatch(link.endpoint, 'an incoming Resource', { link: link.idHex, resource: this.originalHashHex });
    this.done = new Promise((resolve, reject) => {
      this._resolve = resolve;
      this._reject = reject;
    });
    this.done.catch(() => {});
  }

  _progress(bytes) {
    this._watch.progress();
    if (bytes) this.received += bytes;
    this.emit('progress', { received: this.received, size: this.size });
  }

  _segmentComplete(segment, data) {
    this._chunks.push(data);
    this.current = null;
    this.nextSegment = segment.segment + 1;
    if (segment.segment >= this.segments) {
      this.state = 'complete';
      this._watch.stop();
      this.link._transfers.delete(this.originalHashHex);
      const whole = this._chunks.length === 1 ? this._chunks[0] : concat(...this._chunks);
      this._chunks = [];
      this.emit('complete', whole);
      this._resolve(whole);
      return whole;
    }
    this.state = 'between-segments';
    this._watch.progress();
    if (this.request) this.request._betweenSegments();
    return null;
  }

  _fail(error) {
    if (this.state === 'complete' || this.state === 'failed') return;
    this.state = 'failed';
    this._chunks = [];
    this._watch.stop();
    this.link._transfers.delete(this.originalHashHex);
    if (this.current) this.current._fail(error.code, error.message, { quiet: true });
    // §9.3: a response whose transfer fails fails its request at once.
    if (this.request) this.request._fail(error.code === 'closed' ? 'closed' : 'failed', `the response transfer failed: ${error.message}`);
    this.emit('failed', error);
    this._reject(error);
  }
}

/** The receiver's side of one Resource (one segment of a transfer). */
export class IncomingResource {
  constructor(link, ad, transfer) {
    this.link = link;
    this.transfer = transfer;
    this.hash = ad.hash;
    this.hashHex = toHex(ad.hash);
    this.randomHash = ad.randomHash;
    this.flags = ad.flags;
    this.segment = ad.segment;
    this.transferSize = ad.transferSize;
    this.partCount = partCountOf(ad.transferSize);
    this.hashmap = new Array(this.partCount).fill(null);
    this.knownCount = 0;
    this.parts = new Array(this.partCount).fill(null);
    this.receivedCount = 0;
    this.firstMissing = 0;
    this.windows = new ReceiveWindow(link._resourceWindow ?? WINDOW_START);
    this.retriesLeft = RECEIVER_RETRIES;
    this.waitingForHashmap = false;
    this.round = null;
    this.state = 'transferring';
    this._timer = null;
    this._fileHashes(0, ad.hashmap);
  }

  _fileHashes(block, bytes) {
    const start = block * HASHMAP_BLOCK;
    for (let i = 0; i * MAP_HASH_LENGTH < bytes.length && start + i < this.partCount; i++) {
      this.hashmap[start + i] = bytes.slice(i * MAP_HASH_LENGTH, (i + 1) * MAP_HASH_LENGTH);
    }
    while (this.knownCount < this.partCount && this.hashmap[this.knownCount]) this.knownCount++;
  }

  /** The window's size now. */
  get window() {
    return this.windows.window;
  }

  // §10.4, which parts a request names: as many parts in a row as the window,
  // from the first part it lacks; each it lacks and knows the map hash of.
  // At the first whose map hash it does not know, it stops and says ff, with
  // the map hash of the last part it does know.
  async _requestParts() {
    if (this.state !== 'transferring') return;
    const wanted = [];
    let more = false;
    const end = Math.min(this.firstMissing + this.windows.window, this.partCount);
    for (let p = this.firstMissing; p < end; p++) {
      if (!this.hashmap[p]) {
        more = true;
        break;
      }
      if (!this.parts[p]) wanted.push(p);
    }
    const head = more ? concat(Uint8Array.of(0xff), this.hashmap[this.knownCount - 1]) : Uint8Array.of(0x00);
    const plaintext = concat(head, this.hash, ...wanted.map((p) => this.hashmap[p]));
    this.waitingForHashmap = more;
    const raw = await this.link._sendEncrypted(Context.RESOURCE_PART_REQUEST, plaintext, null, { quiet: true });
    const now = this.link.endpoint.clock.now();
    this.round = { asked: new Set(wanted), startedAt: now, requestBytes: raw ? raw.length : 0, firstPartAt: null, dataBytes: 0 };
    const rtt = this.link.rtt ?? 0;
    // Our rule (§10.10): the larger of 4 s and 6 round trips, plus 0.5 s for each retry already used.
    const wait = Math.max(4, 6 * rtt) + 0.5 * (RECEIVER_RETRIES - this.retriesLeft);
    this._arm(wait, () => this._partsTimedOut());
  }

  _arm(seconds, fn) {
    if (this._timer) this._timer.cancel();
    this._timer = this.link.endpoint._after(seconds, 'a Resource timer', fn);
  }

  async _partsTimedOut() {
    if (this.state !== 'transferring') return;
    if (this.retriesLeft <= 0) return this._giveUp('timeout', 'the parts asked for did not come');
    this.retriesLeft--;
    this.windows.shrink();
    await this._requestParts(); // says ff again if the map hashes are still not known
  }

  // §10.5: a part, found by its map hash among the parts asked for.
  async _offerPart(part, packetLength) {
    if (this.state !== 'transferring' || !this.round || this.round.asked.size === 0) return false;
    const mh = await mapHashOf(part, this.randomHash);
    let index = -1;
    for (const p of this.round.asked) {
      if (equal(this.hashmap[p], mh)) {
        index = p;
        break;
      }
    }
    if (index < 0) return false;
    const now = this.link.endpoint.clock.now();
    this.parts[index] = part.slice();
    this.receivedCount++;
    this.retriesLeft = RECEIVER_RETRIES;
    while (this.firstMissing < this.partCount && this.parts[this.firstMissing]) this.firstMissing++;
    const round = this.round;
    round.asked.delete(index);
    round.dataBytes += part.length;
    if (round.firstPartAt === null) {
      // The first measure: the whole request packet as sent and this part's
      // whole packet as received, over the time between them.
      round.firstPartAt = now;
      const elapsed = now - round.startedAt;
      if (elapsed > 0) this.windows.measure((round.requestBytes + packetLength) / elapsed);
    }
    this.transfer._progress(part.length);
    if (round.asked.size === 0) await this._roundComplete(now);
    return true;
  }

  async _roundComplete(now) {
    const round = this.round;
    const elapsed = now - round.startedAt;
    // The second measure: the data of the parts of the round, over the time
    // from the request to the last of them. No time passed, no measure.
    if (elapsed > 0) this.windows.measureRound(round.dataBytes / elapsed);
    this.windows.grow();
    if (this.receivedCount === this.partCount) return this._assemble();
    if (this.waitingForHashmap) return; // after ff, nothing more is asked until the update comes
    await this._requestParts();
  }

  // §10.4: a hashmap update, filed by its block number.
  async _onHashmapUpdate(plaintext) {
    if (this.state !== 'transferring') return;
    let update;
    try {
      update = msgpack.decode(plaintext.subarray(32));
    } catch {
      return;
    }
    if (!Array.isArray(update) || update.length !== 2 || !isWhole(update[0]) || !isBytes(update[1])) return;
    this._fileHashes(update[0], update[1]);
    this.retriesLeft = RECEIVER_RETRIES;
    this.waitingForHashmap = false;
    this.transfer._progress(0);
    await this._requestParts(); // §10.4: the update's arrival makes the next request at once
  }

  // §10.6: join, open, drop the prefix, decompress, check, prove.
  async _assemble() {
    if (this._timer) this._timer.cancel();
    this._timer = null;
    this.state = 'assembling';
    const link = this.link;
    const plaintext = await link._key.open(concat(...this.parts));
    this.parts = null;
    if (!plaintext) return this._fail('corrupt', 'the Resource stream could not be opened');
    let data = plaintext.subarray(4);
    if (this.flags & ResourceFlag.COMPRESSED) {
      const decompress = link.endpoint.decompress;
      try {
        data = await decompress(data, MAX_DECOMPRESSED);
      } catch (error) {
        await this._giveUp('corrupt', `the Resource could not be decompressed: ${error.message || error}`);
        return;
      }
    }
    const check = await sha256(concat(data, this.randomHash));
    if (!equal(check, this.hash)) return this._fail('corrupt', 'the Resource did not check out against its hash');
    const proof = await sha256(concat(data, this.hash));
    await link._sendPlain(Context.RESOURCE_PROOF, concat(this.hash, proof), { proof: true, quiet: true });
    this.state = 'complete';
    this._end();
    this.transfer._progress(0);
    await link._resourceSegmentComplete(this, data.slice());
  }

  _end() {
    if (this._timer) this._timer.cancel();
    this._timer = null;
    this.link._incoming.delete(this.hashHex);
    this.link._resourceWindow = this.windows.window; // only the window carries over (§10.4)
  }

  _onCancelled() {
    this._fail('cancelled', 'the sender cancelled the Resource');
  }

  /** The receiver gives up, and says so (§10.7). */
  async _giveUp(code, message) {
    if (this.state === 'complete' || this.state === 'failed') return;
    if (this.link.state !== 'closed') {
      try {
        await this.link._sendEncrypted(Context.RESOURCE_REJECT, this.hash);
      } catch (error) {
        this.link.endpoint.log('warn', 'the refusal of a Resource could not be sent', { error: String(error) });
      }
    }
    this._fail(code, message);
  }

  _fail(code, message, { quiet = false } = {}) {
    if (this.state === 'complete' || this.state === 'failed') return;
    this.state = 'failed';
    this._end();
    if (!quiet) this.transfer._fail(new ReticulumError(code, message));
  }
}
