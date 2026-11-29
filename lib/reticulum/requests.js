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

  // The other end holds the request: the wait starts, and so does the §1
  // watch on the response beginning (§9.3).
  _delivered() {
    if (this.done) return;
    this.state = 'delivered';
    this.emit('delivered', this);
    this._startWait();
    if (this.watchResponse) {
      // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
      this._watch = new ActionWatch(this.link.endpoint, `the response to a request for ${this.path} beginning`, { link: this.link.idHex, request: this.idHex });
    }
  }

  _startWait() {
    this._stopWait();
    this._timer = this.link.endpoint._after(this.wait, 'a request wait', () => {
      this._timer = null;
      if (this.state === 'delivered' || this.state === 'between-segments') this._fail('timeout', `no response to ${this.path} within ${this.wait.toFixed(2)} s`);
    });
  }

  _stopWait() {
    if (this._timer) this._timer.cancel();
    this._timer = null;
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
    if (this.idHex) this.link._requests.delete(this.idHex);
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
