// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Requests and responses on a link (RETICULUM_BEHAVIOUR.md §9).

import { toHex, utf8 } from './bytes.js';
import { truncatedHash } from './crypto.js';
import { Emitter } from './emitter.js';
import { ReticulumError } from './errors.js';
import * as msgpack from './msgpack.js';
import { ActionWatch } from './watch.js';

/** The path hash: the truncated hash of the path, as UTF-8 (§9.1). */
export async function pathHashOf(path) {
  return truncatedHash(utf8(path));
}

/** The packed request (§9.1): the time as float64, the path hash as bin, then the data. */
export function packRequest(requestedAt, pathHash, data) {
  return msgpack.encode([msgpack.float64(requestedAt), pathHash, data]);
}

/** The packed response (§9.2): the request id as bin, then the data. */
export function packResponse(requestId, data) {
  return msgpack.encode([requestId, data]);
}

/**
 * Reads a packed request or response: an array whose last element is the
 * data. Gives `{ items, dataRaw }`, where `dataRaw` is the data's own msgpack
 * bytes, or null when the bytes are not such an array.
 */
export function unpackWithData(bytes, count) {
  try {
    if (bytes.length < 1 || bytes[0] !== (0x90 | count)) return null;
    const items = [];
    let at = 1;
    let dataStart = at;
    for (let i = 0; i < count; i++) {
      if (i === count - 1) dataStart = at;
      const { value, end } = msgpack.decodeAt(bytes, at);
      items.push(value);
      at = end;
    }
    if (at !== bytes.length) return null;
    return { items, dataRaw: bytes.slice(dataStart) };
  } catch {
    return null;
  }
}

/** The default wait for a response to begin: 6 round trips of the link plus 11.25 seconds (§9.3). */
export function defaultRequestWait(rtt) {
  return 6 * rtt + 11.25;
}

/**
 * A request waiting for its response. `response` settles with the response
 * (`{ data, raw }`: the data, and its own msgpack bytes) or fails with a
 * ReticulumError: timeout, lost, closed, not-up, too-large, failed.
 */
export class PendingRequest extends Emitter {
  constructor(link, path, data, { timeout = null, maxResponseSize = Infinity, failOnLost = true, watch = true } = {}) {
    super();
    this.link = link;
    this.path = path;
    this.data = data;
    this.timeout = timeout;
    this.maxResponseSize = maxResponseSize;
    this.failOnLost = failOnLost;
    this.watchResponse = watch;
    /** The request id (16 bytes), once known. */
    this.id = null;
    this.idHex = null;
    /** queued, sent, uploading, delivered, receiving, answered, failed */
    this.state = 'queued';
    this.sentAs = null; // 'packet' or 'resource'
    this.packetHash = null; // the full hash of the request packet, when sent as one
    this.transfer = null; // the IncomingTransfer of a response sent as a Resource
    // What arrived on the link while this request waited for its response
    // to begin (Link._noteArrival): said if it times out, so a failure
    // tells where the response stopped.
    this.arrivals = [];
    this.arrivalCount = 0;
    // When it went (as a packet of packetSize bytes), when the interface said
    // its node took it, and how many packets the endpoint had received then.
    this.sentAt = null;
    this.carriedAt = null;
    this.packetSize = null;
    this._receivedAtSend = 0;
    this._timer = null;
    this._watch = null;
    this.response = new Promise((resolve, reject) => {
      this._resolve = resolve;
      this._reject = reject;
    });
    this.response.catch(() => {});
  }

  get done() {
    return this.state === 'answered' || this.state === 'failed';
  }

  /** The wait in seconds: the caller's, or 6 round trips plus 11.25 s. */
  get wait() {
    return this.timeout ?? defaultRequestWait(this.link.rtt ?? 0);
  }

  // The other end holds the request: the wait starts, and so does the 5-second
  // watch on the response beginning (§9.3).
  _delivered() {
    if (this.done) return;
    if (this.sentAt === null) {
      this.sentAt = this.link.endpoint.clock.now();
      this._receivedAtSend = this.link.endpoint.received ?? 0;
    }
    this.state = 'delivered';
    this.emit('delivered', this);
    this._startWait();
    if (this.watchResponse) {
      // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
      this._watch = new ActionWatch(this.link.endpoint, `the response to a request for ${this.path} beginning`, { link: this.link.idHex, request: this.idHex });
    }
  }

  _startWait() {
    this._stopWait();
    this._timer = this.link.endpoint._after(this.wait, 'a request wait', () => {
      this._timer = null;
      if (this.state !== 'delivered' && this.state !== 'between-segments') return;
      // What the wait knew, said beside the failure (and kept on the error
      // as `waitSaid`), so a failure says where its response stopped; the
      // error's own message stays short, as it may be shown.
      const said = this.waitSaid();
      this.link.endpoint.log('warn', `the request for ${this.path} on link ${this.link.idHex} got no response within ${this.wait.toFixed(2)} s: ${said}`, { link: this.link.idHex, request: this.idHex });
      this._fail('timeout', `no response to ${this.path} within ${this.wait.toFixed(2)} s`, { waitSaid: said });
    });
  }

  _stopWait() {
    if (this._timer) this._timer.cancel();
    this._timer = null;
  }

  // A packet arrived on the link while this request waited (`label`: what
  // it was, and its size); the first 16 are kept, and all counted.
  _arrived(label) {
    if (this.state !== 'delivered' && this.state !== 'between-segments') return;
    this.arrivalCount++;
    if (this.arrivals.length < 16) this.arrivals.push(label);
  }

  // Its interface said its node took the request packet.
  _carried() {
    if (this.carriedAt === null) this.carriedAt = this.link.endpoint.clock.now();
  }

  /**
   * What a wait that ended without a response knew, said plainly: whether
   * the request packet was taken by the interface's node, what arrived on
   * the link, and how many other packets reached this endpoint meanwhile.
   */
  waitSaid() {
    const parts = [];
    if (this.sentAs === 'packet') {
      const taken = this.carriedAt === null ? 'which its interface never said its node took' : `which its interface said its node took ${Math.max(0, this.carriedAt - this.sentAt).toFixed(1)} s after it went`;
      parts.push(`it went as a packet of ${this.packetSize} bytes, ${taken}`);
    }
    parts.push(`on the link meanwhile: ${this.arrivalsSaid()}`);
    const others = Math.max(0, (this.link.endpoint.received ?? 0) - this._receivedAtSend - this.arrivalCount);
    parts.push(`${others} other packet${others === 1 ? '' : 's'} reached this endpoint meanwhile`);
    return parts.join('; ');
  }

  /** What arrived on the link while it waited, said plainly: "nothing", or each kind with its count. */
  arrivalsSaid() {
    if (!this.arrivalCount) return 'nothing';
    const counts = new Map();
    for (const label of this.arrivals) counts.set(label, (counts.get(label) ?? 0) + 1);
    const said = [...counts].map(([label, n]) => (n > 1 ? `${label} ×${n}` : label)).join(', ');
    const more = this.arrivalCount - this.arrivals.length;
    return `${this.arrivalCount} packet${this.arrivalCount === 1 ? '' : 's'}: ${said}${more > 0 ? `, and ${more} more` : ''}`;
  }

  // The response began: a response packet arrived, or a response Resource was accepted.
  _begins() {
    if (this.done) return;
    this._stopWait();
    this.state = 'receiving';
    if (this._watch) {
      this._watch.succeeded();
      this._watch = null;
    }
  }

  // Our rule (§9.3, a split response): between two segments the request waits
  // again, up to its whole wait from the end of the previous segment.
  _betweenSegments() {
    if (this.done) return;
    this.state = 'between-segments';
    this._startWait();
  }

  _nextSegment() {
    if (this.done) return;
    this._stopWait();
    this.state = 'receiving';
  }

  _answered(packedResponse) {
    if (this.done) return;
    const unpacked = unpackWithData(packedResponse, 2);
    if (!unpacked) return this._fail('invalid', 'the response could not be read');
    this._begins();
    this.state = 'answered';
    this.link._requests.delete(this.idHex);
    this.link._noteFinished?.(this);
    this.link.endpoint._forgetOutbound(this.packetHash);
    this.emit('answered', unpacked.items[1]);
    this._resolve({ data: unpacked.items[1], raw: unpacked.dataRaw, request: this });
  }

  _fail(code, message, details = {}) {
    if (this.done) return;
    this._stopWait();
    if (this._watch) this._watch.cancel();
    this._watch = null;
    this.state = 'failed';
    this.failedWith = code;
    if (this.idHex) this.link._requests.delete(this.idHex);
    this.link._noteFinished?.(this);
    this.link.endpoint._forgetOutbound(this.packetHash);
    const error = Object.assign(new ReticulumError(code, message), details);
    // Our rule (§9.3): the segments of a response already received are dropped.
    if (this.transfer) this.transfer._fail(error);
    this.emit('failed', error);
    this._reject(error);
  }

  // The interface reported the request packet lost (§5.7): Our rule (§9.3)
  // fails it at once, unless the caller asked not to; an abandoned exchange
  // fails nothing.
  _lost(report) {
    if (report.abandoned || !this.failOnLost) return;
    if (this.state === 'delivered') {
      this._fail('lost', report.unsent ? 'the request packet never left' : 'the request packet was reported lost', { unsent: !!report.unsent });
    }
  }
}
