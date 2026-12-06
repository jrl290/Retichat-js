// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Links (RETICULUM_BEHAVIOUR.md §8): an encrypted two-way channel between an
// initiator and a single destination, with the requests (§9) and Resources
// (§10) that travel on it.

import { concat, equal, toHex } from './bytes.js';
import { Ed25519Pair, Ed25519Public, X25519Pair, truncatedHash } from './crypto.js';
import { Emitter } from './emitter.js';
import { ReticulumError } from './errors.js';
import { Identity, deriveTokenKey } from './identity.js';
import * as msgpack from './msgpack.js';
import { Context, DestinationType, LINK_MDU, PacketType, encodePacket, hashablePart, packetHash } from './packet.js';
import { PendingRequest, packRequest, packResponse, pathHashOf, unpackWithData } from './requests.js';
import {
  IncomingResource,
  IncomingTransfer,
  MAX_ADVERTISED,
  MAX_SEGMENT,
  OutgoingResource,
  ResourceFlag,
  decodeAdvertisement,
} from './resource.js';
import { groundLinkKeys } from './stamps.js';
import { ActionWatch } from './watch.js';

// What a link packet is, in plain words, for what a waiting request heard
// (PendingRequest.arrivalsSaid) and for the logs.
const CONTEXT_SAID = new Map([
  [Context.NONE, 'a data packet'],
  [Context.RESOURCE_PART, 'a Resource part'],
  [Context.RESOURCE_ADVERTISEMENT, 'a Resource advertisement'],
  [Context.RESOURCE_PART_REQUEST, 'a Resource part request'],
  [Context.RESOURCE_HASHMAP_UPDATE, 'a Resource hashmap update'],
  [Context.RESOURCE_PROOF, 'a Resource proof'],
  [Context.RESOURCE_CANCEL, 'a Resource cancel'],
  [Context.RESOURCE_REJECT, 'a Resource refusal'],
  [Context.REQUEST, 'a request'],
  [Context.RESPONSE, 'a response'],
  [Context.KEEPALIVE, 'a keepalive'],
  [Context.IDENTIFY, 'an identify'],
  [Context.CLOSE, 'a close'],
  [Context.ROUND_TRIP, 'a round trip'],
  [Context.CHANNEL, 'a channel packet'],
]);
const contextSaid = (context) => CONTEXT_SAID.get(context) ?? `a packet of context ${context}`;
// A Resource advertisement's flags, in words.
const flagsSaid = (flags) =>
  [
    [ResourceFlag.ENCRYPTED, 'encrypted'],
    [ResourceFlag.COMPRESSED, 'compressed'],
    [ResourceFlag.SPLIT, 'split'],
    [ResourceFlag.REQUEST, 'request'],
    [ResourceFlag.RESPONSE, 'response'],
    [ResourceFlag.METADATA, 'metadata'],
  ]
    .filter(([bit]) => flags & bit)
    .map(([, word]) => word)
    .join(', ') || 'none';

export const LinkState = Object.freeze({
  PENDING: 'pending', // the initiator has sent its request and waits for the proof
  HANDSHAKE: 'handshake', // the responder has sent its proof and waits for the round-trip packet
  ACTIVE: 'active',
  STALE: 'stale',
  CLOSED: 'closed',
});

/** Mode 1, AES-256-CBC, the only link mode in use (§8.1). */
export const LINK_MODE_AES_256_CBC = 1;
/** Our rule (§8.9): the hops counted when the hop count to a destination is not known. */
export const UNKNOWN_HOPS = 4;
export const KEEPALIVE_MAX_SECONDS = 360;
export const KEEPALIVE_MIN_SECONDS = 5;

/** The keepalive interval for a round trip (§8.7): 360 / 1.75 times it, between 5 and 360 seconds; 360 before the link is up. */
export function keepaliveSeconds(rtt) {
  if (rtt === null || rtt === undefined) return KEEPALIVE_MAX_SECONDS;
  return Math.min(KEEPALIVE_MAX_SECONDS, Math.max(KEEPALIVE_MIN_SECONDS, (rtt * 360) / 1.75));
}

/** The link id (§8.1): the truncated hash of the request's hashable part, without signalling bytes. */
export async function linkIdOf(raw, dataLength) {
  let hashable = hashablePart(raw);
  if (dataLength === 67) hashable = hashable.subarray(0, hashable.length - 3);
  return truncatedHash(hashable);
}

/** The three signalling bytes for an MTU and mode (§8.1). The browser never sends them; tests do. */
export function signallingBytes(mtu, mode = LINK_MODE_AES_256_CBC) {
  const v = ((mode & 0x07) << 21) | (mtu & 0x1fffff);
  return Uint8Array.of((v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
}

/** A packet sent on a link whose proof is awaited (§8.5). */
export class SentLinkPacket extends Emitter {
  constructor(link, raw, hash) {
    super();
    this.link = link;
    this.raw = raw;
    this.hash = hash;
    this.state = 'sent';
    this.watch = null;
    this.proved = new Promise((resolve, reject) => {
      this._resolve = resolve;
      this._reject = reject;
    });
    this.proved.catch(() => {});
  }

  _proved() {
    this.state = 'proved';
    if (this.watch) this.watch.succeeded();
    this.emit('proved', this);
    this._resolve(this);
  }

  _fail(code, message) {
    if (this.state !== 'sent') return;
    this.state = 'failed';
    if (this.watch) this.watch.cancel();
    this._reject(new ReticulumError(code, message));
  }

  /** Stops waiting for the proof. */
  forget() {
    if (this.state !== 'sent') return;
    this.link._sent.delete(toHex(this.hash));
    this._fail('cancelled', 'no longer waiting for the proof');
  }
}

/** Ordinary data received on a link (§8.4). */
export class LinkPacket {
  constructor(link, data, hash) {
    this.link = link;
    this.data = data;
    /** The full packet hash. */
    this.hash = hash;
  }

  /** Sends the proof of this packet (§8.5). */
  prove() {
    return this.link._prove(this.hash);
  }
}

export class Link extends Emitter {
  constructor(endpoint, role) {
    super();
    this.endpoint = endpoint;
    /** 'initiator' or 'responder'. */
    this.role = role;
    this.state = role === 'initiator' ? LinkState.PENDING : LinkState.HANDSHAKE;
    this.id = null;
    this.idHex = null;
    /** Initiator: what is known of the destination. */
    this.remote = null;
    /** Responder: our own destination the link was made to. */
    this.destination = null;
    /** The other end's identity: the destination's for an initiator; for a responder, the one the initiator identified as, or null. */
    this.remoteIdentity = null;
    /** The link's round trip in seconds, once up. */
    this.rtt = null;
    this.mdu = LINK_MDU;
    this.hops = null;
    this.cameUpAt = null;
    this.closeReason = null;
    this._key = null;
    this._x25519 = null;
    this._ed25519 = null;
    this._peerVerifier = null; // checks the other end's signatures on the link
    this._peerRtt = null; // responder: the round trip the initiator reported
    this._identified = false;
    this._requestSentAt = null;
    this._requestHash = null;
    this._proofSentAt = null;
    this._lastInbound = null;
    this._lastProof = null;
    this._lastSent = null;
    this._lastPing = null;
    this._staleSince = null;
    this._timer = null;
    this._timerDue = null;
    this._deadline = null;
    this._watch = null;
    this._keySearch = null; // aborts the search for a key worth the link cost (§13.3)
    this._opening = null; // settles once that search has ended in a request or a failure
    this._handlers = new Map();
    this._requests = new Map();
    // Requests that no longer wait, the last 32, by id: what a late
    // response or advertisement for one of them is said to answer.
    this._finishedRequests = new Map();
    this._outgoing = new Map();
    this._incoming = new Map();
    this._transfers = new Map();
    this._judging = new Set();
    this._refusalsSaid = new Set(); // Resources refused for what they are, said once each
    this._advertisementsSaid = new Set(); // advertisements said while a request waits, once each
    this._sent = new Map();
    this._resourceWindow = null;
    this._resourcePolicy = 'none';
    this._maxRequestSize = Infinity;
    this._proveAll = false;
    this.established = new Promise((resolve, reject) => {
      this._resolveEstablished = resolve;
      this._rejectEstablished = reject;
    });
    this.established.catch(() => {});
  }

  /** The keepalive interval of this end (§8.7). */
  get keepalive() {
    return keepaliveSeconds(this.rtt);
  }

  /** The stale time: twice the keepalive interval (§8.7). */
  get staleTime() {
    return 2 * this.keepalive;
  }

  /** What this end takes of ordinary Resources: 'none', 'all', or `(offer) => boolean | Promise<boolean>` (§10.9). */
  get resources() {
    return this.destination ? this.destination.resources : this._resourcePolicy;
  }

  set resources(policy) {
    this._resourcePolicy = policy;
    if (this.destination) this.destination.resources = policy;
  }

  get maxRequestSize() {
    return this.destination ? this.destination.maxRequestSize : this._maxRequestSize;
  }

  get proveLinkPackets() {
    return this.destination ? this.destination.proveLinkPackets : this._proveAll;
  }

  get isUp() {
    return this.state === LinkState.ACTIVE || this.state === LinkState.STALE;
  }

  // ---- opening (§8.1–§8.3) ------------------------------------------------

  static initiate(endpoint, known, options = {}) {
    const link = new Link(endpoint, 'initiator');
    link.remote = known;
    link.remoteIdentity = known.identity;
    link._peerVerifier = known.identity;
    link.hops = known.hops ?? UNKNOWN_HOPS;
    link._resourcePolicy = options.resources ?? 'none';
    link._maxRequestSize = options.maxRequestSize ?? Infinity;
    link._proveAll = !!options.proveLinkPackets;
    return link;
  }

  // Sends the request. A destination whose last good announce stamp named a
  // link cost above 0 drops a request whose X25519 key is not worth it
  // (§13.3), so for one the keys are searched for first. The search runs
  // outside the endpoint's queue, which goes on with everything else, and
  // the request joins the queue once the keys are found.
  _open() {
    const ep = this.endpoint;
    const fail = (error) => this._teardown(error.code || 'failed', `the link request could not be sent: ${error.message}`);
    const cost = this.remote.linkCost;
    if (!(cost > 0)) {
      ep._background('opening a link', () => this._sendRequest().catch(fail));
      return;
    }
    const started = ep.clock.now();
    this._keySearch = new AbortController();
    this._opening = groundLinkKeys({ destinationHash: this.remote.hash, cost, random: ep.random, clock: ep.clock, signal: this._keySearch.signal }).then(
      (keys) =>
        ep.run(() => {
          this._keySearch = null;
          if (this.state !== LinkState.PENDING) return undefined;
          ep.log('debug', 'a link key worth the link cost was found', { destination: this.remote.hashHex, cost, tries: keys.tries, seconds: ep.clock.now() - started });
          return this._sendRequest(null, keys).catch(fail);
        }),
      // A search stopped by the link's close finds the link closed already.
      (error) => ep.run(() => this._teardown(error.code || 'failed', error.message)),
    );
  }

  // The initiator's request: its new X25519 and Ed25519 public keys, 64
  // bytes, no signalling bytes (§8.1). `keys` are the pairs a search found
  // (§13.3); without them, new pairs are made.
  async _sendRequest(signalling = null, keys = null) {
    const ep = this.endpoint;
    this._x25519 = keys ? keys.x25519 : await X25519Pair.fromPrivate(ep.random(32));
    this._ed25519 = keys ? keys.ed25519 : await Ed25519Pair.fromSeed(ep.random(32));
    const data = concat(this._x25519.publicKey, this._ed25519.publicKey, signalling || new Uint8Array(0));
    const raw = encodePacket({
      packetType: PacketType.LINK_REQUEST,
      destinationType: DestinationType.SINGLE,
      destination: this.remote.hash,
      context: Context.NONE,
      data,
    });
    this.id = await linkIdOf(raw, data.length);
    this.idHex = toHex(this.id);
    if (ep._links.has(this.idHex)) throw new ReticulumError('invalid', 'a link with this id already exists');
    ep._links.set(this.idHex, this);
    this._requestSentAt = ep.clock.now();
    try {
      this._requestHash = await ep._transmit(raw, (report) => this._requestLost(report));
    } catch (error) {
      this._teardown(error.code || 'no-interface', `the link request could not be sent: ${error.message}`);
      return raw;
    }
    this._lastSent = this._requestSentAt;
    // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
    this._watch = new ActionWatch(ep, 'a link coming up', { link: this.idHex, destination: this.remote.hashHex });
    // §8.9: 6 seconds plus 6 per hop, counting at least one; a ceiling, not an expectation.
    const wait = 6 + 6 * Math.max(1, this.hops);
    this._deadline = ep._after(wait, 'a link establishment wait', () => {
      if (this.state === LinkState.PENDING) this._teardown('timeout', `no valid proof came within ${wait} s`);
    });
    return raw;
  }

  // Our rule (§8.9): a link request reported lost fails the attempt at once;
  // an abandoned exchange fails nothing.
  _requestLost(report) {
    if (report.abandoned || this.state !== LinkState.PENDING) return;
    this._teardown('lost', 'the link request was reported lost');
  }

  // §8.2: the initiator checks the proof.
  async _receiveLinkProof(packet) {
    if (this.role !== 'initiator' || this.state !== LinkState.PENDING) return;
    const data = packet.data;
    if (data.length !== 96 && data.length !== 99) return this.endpoint.log('debug', 'a link proof of the wrong length was ignored', { link: this.idHex });
    if (data.length === 99 && data[96] >> 5 !== LINK_MODE_AES_256_CBC) return this.endpoint.log('debug', 'a link proof with another mode was ignored', { link: this.idHex });
    const signature = data.subarray(0, 64);
    const peerX25519 = data.subarray(64, 96);
    const signalling = data.subarray(96);
    const signed = concat(this.id, peerX25519, this.remoteIdentity.signingPublic, signalling);
    if (!(await this.remoteIdentity.verify(signed, signature))) {
      return this.endpoint.log('warn', 'a link proof with a bad signature was ignored', { link: this.idHex });
    }
    const shared = await this._x25519.agree(peerX25519);
    if (!shared) return this.endpoint.log('warn', 'no key could be agreed for a link', { link: this.idHex });
    this._key = await deriveTokenKey(shared, this.id);
    const now = this.endpoint.clock.now();
    this.rtt = now - this._requestSentAt;
    this.endpoint._forgetOutbound(this._requestHash);
    if (this._deadline) this._deadline.cancel();
    this._deadline = null;
    this._up(now);
    this._schedule();
    // §8.3: the round trip, as msgpack float64.
    await this._sendEncrypted(Context.ROUND_TRIP, msgpack.encode(msgpack.float64(this.rtt)), null, { quiet: true });
  }

  /** As the responder: a link request reached one of our destinations that accepts links (§8.1). */
  static async accept(endpoint, destination, packet) {
    const data = packet.data;
    if (data.length !== 64 && data.length !== 67) return endpoint.log('debug', 'a link request of the wrong length was refused', {});
    if (data.length === 67 && data[64] >> 5 !== LINK_MODE_AES_256_CBC) return endpoint.log('debug', 'a link request with another mode was refused', {});
    const id = await linkIdOf(packet.raw, data.length);
    const idHex = toHex(id);
    if (endpoint._links.has(idHex)) return; // a copy of a request already answered
    const link = new Link(endpoint, 'responder');
    link.id = id;
    link.idHex = idHex;
    link.destination = destination;
    link.hops = packet.hops;
    link._peerVerifier = new Ed25519Public(data.subarray(32, 64));
    link._x25519 = await X25519Pair.fromPrivate(endpoint.random(32));
    const shared = await link._x25519.agree(data.subarray(0, 32));
    if (!shared) return endpoint.log('warn', 'no key could be agreed for a link request', {});
    link._key = await deriveTokenKey(shared, id);
    // §8.2: the browser's proof has no signalling bytes: 96 bytes of data.
    const identity = destination.identity;
    const signature = await identity.sign(concat(id, link._x25519.publicKey, identity.signingPublic));
    const raw = encodePacket({
      packetType: PacketType.PROOF,
      destinationType: DestinationType.LINK,
      destination: id,
      context: Context.LINK_REQUEST_PROOF,
      data: concat(signature, link._x25519.publicKey),
    });
    endpoint._links.set(idHex, link);
    try {
      await endpoint._transmit(raw);
    } catch (error) {
      link._teardown(error.code || 'no-interface', `the link proof could not be sent: ${error.message}`);
      return;
    }
    const now = endpoint.clock.now();
    link._proofSentAt = now;
    link._lastSent = now;
    // §8.9: 6 seconds per hop of the request, at least one, plus 360.
    const wait = 6 * Math.max(1, link.hops) + 360;
    link._deadline = endpoint._after(wait, 'a link handshake wait', () => {
      if (link.state === LinkState.HANDSHAKE) return link._close('timeout', `no round-trip packet came within ${wait} s`);
    });
    return link;
  }

  // §8.3: the responder opens the round-trip packet; the link is up.
  async _receiveRoundTrip(packet) {
    const plaintext = await this._key.open(packet.data);
    if (!plaintext) return;
    let value;
    try {
      value = Number(msgpack.decode(plaintext));
    } catch {
      return;
    }
    if (!Number.isFinite(value)) return;
    const now = this.endpoint.clock.now();
    this._peerRtt = Math.max(0, value);
    this.rtt = Math.max(this._peerRtt, now - this._proofSentAt);
    if (this._deadline) this._deadline.cancel();
    this._deadline = null;
    this._lastInbound = now;
    this._up(now);
    this.destination.emit('link', this);
    this._schedule();
  }

  _up(now) {
    this.state = LinkState.ACTIVE;
    this.cameUpAt = now;
    if (this._watch) this._watch.succeeded();
    this._watch = null;
    this.emit('up', this);
    this._resolveEstablished(this);
  }

  // ---- sending --------------------------------------------------------------

  _requireUp() {
    if (this.state === LinkState.CLOSED) throw new ReticulumError('closed', 'the link is closed');
    if (!this.isUp) throw new ReticulumError('not-up', 'the link is not up yet');
  }

  // The packet of an encrypted context on this link. Our rule (§5.3): never
  // more plaintext than the link MDU, 431 bytes; a send over it fails at once.
  async _seal(context, plaintext) {
    this._requireUp();
    if (plaintext.length > LINK_MDU) throw new ReticulumError('too-long', `${plaintext.length} bytes is more than a link packet carries (${LINK_MDU})`);
    return encodePacket({
      packetType: PacketType.DATA,
      destinationType: DestinationType.LINK,
      destination: this.id,
      context,
      data: await this._key.seal(plaintext, this.endpoint.random(16)),
    });
  }

  async _put(raw, onLost = null) {
    const hash = await this.endpoint._transmit(raw, onLost);
    this._lastSent = this.endpoint.clock.now();
    return hash;
  }

  // `quiet` is for Reticulum's own sends (keepalives, retransmissions, parts,
  // proofs): one the interface refuses is logged and the protocol goes on, as
  // if the packet had been lost on the way. A send the application asked for
  // fails at once instead.
  async _sendEncrypted(context, plaintext, onLost = null, { quiet = false } = {}) {
    let raw = null;
    try {
      raw = await this._seal(context, plaintext);
      await this._put(raw, onLost);
    } catch (error) {
      if (!quiet) throw error;
      this.endpoint.log('debug', `a link packet (context ${context}) was not sent: ${error.message}`, { link: this.idHex });
    }
    return raw;
  }

  // A packet whose data is not encrypted: keepalives, Resource parts and proofs (§5.4).
  async _sendPlain(context, data, { proof = false, quiet = false } = {}) {
    let raw = null;
    try {
      this._requireUp();
      raw = encodePacket({
        packetType: proof ? PacketType.PROOF : PacketType.DATA,
        destinationType: DestinationType.LINK,
        destination: this.id,
        context,
        data,
      });
      await this._put(raw);
    } catch (error) {
      if (!quiet) throw error;
      this.endpoint.log('debug', `a link packet (context ${context}) was not sent: ${error.message}`, { link: this.idHex });
    }
    return raw;
  }

  /**
   * Sends `data` (at most 431 bytes) on the link (§8.4). Gives a
   * SentLinkPacket; with `expectProof`, its `proved` settles when the other
   * end proves it (§8.5). A closed link sends nothing: the send fails.
   */
  send(data, { expectProof = false } = {}) {
    return this.endpoint.run(async () => {
      const raw = await this._seal(Context.NONE, data);
      const hash = await this._put(raw);
      const sent = new SentLinkPacket(this, raw, hash);
      if (expectProof) {
        this._sent.set(toHex(hash), sent);
        // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
        sent.watch = new ActionWatch(this.endpoint, 'a link packet being proved', { link: this.idHex });
      }
      return sent;
    });
  }

  /** The initiator tells the responder who it is, over the link (§8.6). */
  identify(identity) {
    return this.endpoint.run(async () => {
      if (this.role !== 'initiator') throw new ReticulumError('invalid', 'a responder never identifies');
      const signature = await identity.sign(concat(this.id, identity.publicKey));
      await this._sendEncrypted(Context.IDENTIFY, concat(identity.publicKey, signature));
    });
  }

  /**
   * Sends a request for `path` with `data` (any msgpack value; null for
   * none) and gives a PendingRequest at once (§9). Options: `timeout`
   * (seconds; default 6 round trips plus 11.25 s), `maxResponseSize`
   * (bytes), `failOnLost` (default true), `watch` (the 5-second response watch,
   * default true).
   */
  request(path, data = null, options = {}) {
    const request = new PendingRequest(this, path, data, options);
    this.endpoint._background('sending a request', () =>
      this._sendRequestMessage(request).catch((error) => request._fail(error.code || 'failed', `the request could not be sent: ${error.message}`)),
    );
    return request;
  }

  async _sendRequestMessage(request) {
    if (this.state === LinkState.CLOSED) return request._fail('closed', 'the link is closed; nothing was sent');
    if (!this.isUp) return request._fail('not-up', 'the link is not up yet; nothing was sent');
    const packed = packRequest(this.endpoint.clock.now(), await pathHashOf(request.path), request.data);
    if (packed.length <= LINK_MDU) {
      const raw = await this._seal(Context.REQUEST, packed);
      request.id = (await packetHash(raw)).slice(0, 16);
      request.idHex = toHex(request.id);
      request.sentAs = 'packet';
      request.packetSize = raw.length;
      this._requests.set(request.idHex, request);
      // Lost, or taken by the interface's node: either is the request's to hear.
      const tracker = (report) => request._lost(report);
      tracker.onCarried = () => request._carried();
      try {
        request.packetHash = await this._put(raw, tracker);
      } catch (error) {
        return request._fail(error.code || 'no-interface', error.message);
      }
      request.state = 'sent';
      request._delivered();
      return;
    }
    request.id = await truncatedHash(packed);
    request.idHex = toHex(request.id);
    request.sentAs = 'resource';
    request.state = 'uploading';
    this._requests.set(request.idHex, request);
    let upload;
    try {
      upload = new OutgoingResource(this, packed, { kind: 'request', requestId: request.id, advertisementWait: request.wait + 1 });
    } catch (error) {
      return request._fail(error.code || 'too-long', error.message);
    }
    request.upload = upload;
    upload.on('complete', () => request._delivered());
    upload.on('failed', (error) => request._fail('failed', `the request could not be delivered: ${error.message}`));
    try {
      await upload._start();
    } catch (error) {
      upload._fail(error.code || 'failed', error.message);
    }
  }

  /**
   * Answers requests for `path` that the other end sends on this link (§9).
   * `handler(request)` gives the response's data, or undefined for none;
   * `allow(remoteIdentity, link)` may refuse the requester.
   */
  async handle(path, handler, { allow = null } = {}) {
    const key = toHex(await pathHashOf(path));
    if (handler === null) this._handlers.delete(key);
    else this._handlers.set(key, { path, handler, allow });
  }

  /**
   * Sends `data` (at most 1,048,575 bytes) as a Resource (§10). Gives the
   * OutgoingResource at once; its `done` settles when the receiver proves it.
   */
  sendResource(data) {
    const resource = new OutgoingResource(this, data, { kind: 'data' });
    this.endpoint._background('sending a Resource', async () => {
      if (!this.isUp) return resource._fail(this.state === LinkState.CLOSED ? 'closed' : 'not-up', 'the link is not up');
      try {
        await resource._start();
      } catch (error) {
        resource._fail(error.code || 'failed', `the Resource could not be sent: ${error.message}`);
      }
    });
    return resource;
  }

  /**
   * Closes the link (§8.8). Only an initiator's link still waiting for its
   * proof closes without sending anything: it has no key yet. Every other
   * link sends the close, a responder's link in its handshake included.
   */
  close() {
    return this.endpoint.run(() => this._close('closed', 'closed by this end', { byThisEnd: true }));
  }

  async _close(code, reason, { byThisEnd = false } = {}) {
    if (this.state === LinkState.CLOSED) return;
    if (this.state !== LinkState.PENDING && this._key) {
      try {
        const raw = encodePacket({
          packetType: PacketType.DATA,
          destinationType: DestinationType.LINK,
          destination: this.id,
          context: Context.CLOSE,
          data: await this._key.seal(this.id, this.endpoint.random(16)),
        });
        await this._put(raw);
      } catch (error) {
        this.endpoint.log('warn', 'the link close could not be sent', { link: this.idHex, error: String(error) });
      }
    }
    this._teardown(code, reason, { byThisEnd });
  }

  // ---- receiving (§8.4) -----------------------------------------------------

  async _receive(packet) {
    if (this.state === LinkState.CLOSED || this.state === LinkState.PENDING) return;
    if (this.state === LinkState.HANDSHAKE) {
      // §8.3: before the round-trip packet, the responder takes only it and a
      // close, and drops every other packet on the link, keepalives included.
      if (packet.context === Context.ROUND_TRIP) return this._receiveRoundTrip(packet);
      if (packet.context === Context.CLOSE) {
        const plaintext = await this._key.open(packet.data);
        if (plaintext && equal(plaintext, this.id)) this._teardown('closed', 'closed by the other end');
      }
      return;
    }
    if (this._requests.size) this._noteArrival(packet);
    switch (packet.context) {
      case Context.KEEPALIVE:
        return this._receiveKeepalive(packet);
      case Context.RESOURCE_PART: {
        for (const resource of [...this._incoming.values()]) {
          if (await resource._offerPart(packet.data, packet.raw.length)) {
            this._heard();
            return;
          }
        }
        return;
      }
      case Context.CACHE_REQUEST:
        return; // not used; ignored
      default:
        break;
    }
    const plaintext = await this._key.open(packet.data);
    if (!plaintext) {
      // Said, while a request waits: it could have been its response.
      const waiting = this._waitingRequests();
      if (waiting.length) {
        return this.endpoint.log('warn', `${contextSaid(packet.context)} of ${packet.raw.length} bytes on link ${this.idHex} could not be opened, and was dropped, while ${this._waitingSaid(waiting)}`, { link: this.idHex });
      }
      return this.endpoint.log('debug', 'a link packet that could not be opened was dropped', { link: this.idHex });
    }
    this._heard();
    switch (packet.context) {
      case Context.NONE: {
        const hash = await packetHash(packet.raw);
        const received = new LinkPacket(this, plaintext, hash);
        if (this.proveLinkPackets) await this._proveNow(hash, { quiet: true });
        this.emit('data', received);
        return;
      }
      case Context.RESOURCE_ADVERTISEMENT:
        return this._onAdvertisement(plaintext);
      case Context.RESOURCE_PART_REQUEST: {
        const at = plaintext[0] === 0xff ? 5 : 1;
        const resource = this._outgoing.get(toHex(plaintext.subarray(at, at + 32)));
        if (resource) await resource._onPartRequest(plaintext);
        return;
      }
      case Context.RESOURCE_HASHMAP_UPDATE: {
        const resource = this._incoming.get(toHex(plaintext.subarray(0, 32)));
        if (resource) await resource._onHashmapUpdate(plaintext);
        return;
      }
      case Context.RESOURCE_CANCEL: {
        const resource = this._incoming.get(toHex(plaintext.subarray(0, 32)));
        if (resource) resource._onCancelled();
        return;
      }
      case Context.RESOURCE_REJECT: {
        const resource = this._outgoing.get(toHex(plaintext.subarray(0, 32)));
        if (resource) resource._onRejected();
        return;
      }
      case Context.REQUEST:
        return this._onRequest(plaintext, (await packetHash(packet.raw)).slice(0, 16));
      case Context.RESPONSE:
        return this._onResponse(plaintext);
      case Context.IDENTIFY:
        return this._onIdentify(plaintext);
      case Context.CLOSE:
        if (equal(plaintext, this.id)) this._teardown('closed', 'closed by the other end');
        return;
      default:
        return; // the round trip again, commands, channels: not used here
    }
  }

  // Any packet received on the link counts as hearing from the other end,
  // and makes a stale link active again (§8.7).
  _heard() {
    this._lastInbound = this.endpoint.clock.now();
    if (this.state === LinkState.STALE) {
      this.state = LinkState.ACTIVE;
      this._staleSince = null;
      this.emit('active', this);
    }
    this._schedule();
  }

  // §8.7: an initiator pings with ff; a responder answers fe, but only when it
  // has sent nothing for the initiator's keepalive interval (Our rule).
  async _receiveKeepalive(packet) {
    if (packet.data.length !== 1) return;
    const byte = packet.data[0];
    if (byte !== 0xff && byte !== 0xfe) return;
    this._heard();
    if (this.role !== 'responder' || byte !== 0xff) return;
    const now = this.endpoint.clock.now();
    const gate = keepaliveSeconds(this._peerRtt ?? this.rtt);
    if (this._lastSent === null || now - this._lastSent >= gate) await this._sendPlain(Context.KEEPALIVE, Uint8Array.of(0xfe), { quiet: true });
  }

  // §8.5: a proof of one of our packets on this link.
  async _receiveProof(packet) {
    if (!this.isUp) return;
    const data = packet.data;
    if (data.length !== 96) return;
    const hash = data.subarray(0, 32);
    const sent = this._sent.get(toHex(hash));
    if (!sent) return;
    if (!(await this._peerVerifier.verify(hash, data.subarray(32)))) return;
    this._sent.delete(toHex(hash));
    this._lastProof = this.endpoint.clock.now(); // heard from, but a proof alone does not make a stale link active
    sent._proved();
    this._schedule();
  }

  async _receiveResourceProof(packet) {
    if (!this.isUp) return;
    const data = packet.data;
    const resource = this._outgoing.get(toHex(data.subarray(0, 32)));
    if (!resource) return;
    resource._onProof(data);
    if (resource.state === 'complete') {
      this._lastProof = this.endpoint.clock.now();
      this._schedule();
    }
  }

  _prove(hash) {
    return this.endpoint.run(() => this._proveNow(hash));
  }

  // §8.5: the hash, then its signature: the initiator signs with its link
  // key, the responder with its destination's identity.
  async _proveNow(hash, { quiet = false } = {}) {
    this._requireUp();
    const signature = this.role === 'initiator' ? await this._ed25519.sign(hash) : await this.destination.identity.sign(hash);
    return this._sendPlain(Context.NONE, concat(hash, signature), { proof: true, quiet });
  }

  async _onIdentify(plaintext) {
    if (this.role !== 'responder' || this._identified || plaintext.length !== 128) return;
    const identity = await Identity.fromPublicKey(plaintext.subarray(0, 64));
    if (!(await identity.verify(concat(this.id, identity.publicKey), plaintext.subarray(64)))) return;
    this._identified = true;
    this.remoteIdentity = identity;
    this.emit('identified', identity);
  }

  // ---- requests and responses (§9) ----------------------------------------

  _handlerFor(pathHashHex) {
    return this._handlers.get(pathHashHex) || (this.destination ? this.destination.handlers.get(pathHashHex) : null) || null;
  }

  _hasHandlers() {
    return this._handlers.size > 0 || (this.destination ? this.destination.handlers.size > 0 : false);
  }

  async _onRequest(packed, requestId) {
    if (packed.length > this.maxRequestSize) return this.endpoint.log('debug', 'a request over the size limit was ignored', { link: this.idHex });
    const unpacked = unpackWithData(packed, 3);
    if (!unpacked) return;
    const [requestedAt, pathHash, data] = unpacked.items;
    if (!(pathHash instanceof Uint8Array)) return;
    const entry = this._handlerFor(toHex(pathHash));
    if (!entry) return;
    const request = {
      path: entry.path,
      data,
      raw: unpacked.dataRaw,
      requestId,
      requestedAt: Number(requestedAt),
      link: this,
      remoteIdentity: this.remoteIdentity,
    };
    // The handler runs outside the endpoint's order, so it may itself use the link.
    Promise.resolve()
      .then(async () => {
        if (entry.allow && !(await entry.allow(this.remoteIdentity, this))) return undefined;
        return entry.handler(request);
      })
      .then(
        (result) => {
          if (result !== undefined) this.endpoint._background('sending a response', () => this._respond(requestId, result));
        },
        (error) => this.endpoint.log('error', `the handler for ${entry.path} threw`, { error: String(error && error.stack ? error.stack : error) }),
      );
  }

  // §9.2: one packet when it fits, otherwise a Resource marked as a response.
  async _respond(requestId, value) {
    if (!this.isUp) return;
    const packed = packResponse(requestId, value);
    if (packed.length <= LINK_MDU) {
      await this._sendEncrypted(Context.RESPONSE, packed, null, { quiet: true });
      return;
    }
    if (packed.length > MAX_SEGMENT) {
      this.endpoint.log('error', 'a response longer than one Resource was not sent; the browser never sends a split Resource (§10.8)', { link: this.idHex });
      return;
    }
    const resource = new OutgoingResource(this, packed, { kind: 'response', requestId });
    try {
      await resource._start();
    } catch (error) {
      resource._fail(error.code || 'failed', `the response could not be sent: ${error.message}`);
    }
  }

  _onResponse(packed) {
    const unpacked = unpackWithData(packed, 2);
    if (!unpacked || !(unpacked.items[0] instanceof Uint8Array)) {
      return this.endpoint.log('warn', `a response of ${packed.length} bytes on link ${this.idHex} could not be read, and was dropped`, { link: this.idHex });
    }
    const request = this._requests.get(toHex(unpacked.items[0]));
    if (!request || request.done) {
      // A response for no waiting request is dropped, and said.
      return this.endpoint.log('warn', `a response of ${packed.length} bytes on link ${this.idHex} ${this._answersSaid(unpacked.items[0])}, and was dropped`, { link: this.idHex });
    }
    if (packed.length > request.maxResponseSize) {
      request._begins();
      return request._fail('too-large', `the response of ${packed.length} bytes is over the ${request.maxResponseSize} the request takes`);
    }
    request._answered(packed);
  }

  // ---- what arrives while a request waits ---------------------------------

  /** The requests on this link still waiting for their response to begin. */
  _waitingRequests() {
    return [...this._requests.values()].filter((r) => r.state === 'delivered' || r.state === 'between-segments');
  }

  _waitingSaid(waiting) {
    const paths = waiting.map((r) => r.path);
    return `${paths.length === 1 ? 'a request waits' : `${paths.length} requests wait`} (${paths.join(', ')})`;
  }

  // Each waiting request hears of every packet that arrives on its link:
  // what it was, and its size.
  _noteArrival(packet) {
    const label = `${contextSaid(packet.context)} (${packet.raw.length} B)`;
    for (const request of this._requests.values()) request._arrived(label);
  }

  // A request that no longer waits, kept for a while by id, so a late
  // response or advertisement says what it answered.
  _noteFinished(request) {
    if (!request.idHex) return;
    this._finishedRequests.delete(request.idHex);
    this._finishedRequests.set(request.idHex, { path: request.path, outcome: request.state === 'answered' ? 'was answered' : `failed (${request.failedWith})`, at: this.endpoint.clock.now() });
    if (this._finishedRequests.size > 32) this._finishedRequests.delete(this._finishedRequests.keys().next().value);
  }

  // What request id `requestId` is, for a response or an advertisement that
  // answers no request waiting here.
  _answersSaid(requestId) {
    const hex = toHex(requestId);
    const finished = this._finishedRequests.get(hex);
    if (finished) return `answers the request ${hex} for ${finished.path}, which ${finished.outcome} ${(this.endpoint.clock.now() - finished.at).toFixed(1)} s before`;
    return `answers the request ${hex}, which this link never sent or no longer knows`;
  }

  // An advertisement, said with what became of it, when a request waits on
  // this link or it names one (`decision`: taken, refused, ignored, and why).
  _sayAdvertisement(ad, decision, level = 'info') {
    const waiting = this._waitingRequests();
    if (!waiting.length && ad.requestId === null) return;
    // Once for each Resource: one not taken is advertised again.
    const hex = toHex(ad.hash);
    if (this._advertisementsSaid.has(hex)) return;
    if (this._advertisementsSaid.size >= 256) this._advertisementsSaid.clear();
    this._advertisementsSaid.add(hex);
    const forRequest = ad.requestId !== null ? `, for the request ${toHex(ad.requestId)}` : '';
    const meanwhile = waiting.length ? ` (${this._waitingSaid(waiting)})` : '';
    this.endpoint.log(level, `a Resource advertisement on link ${this.idHex}: ${ad.dataSize} bytes in ${ad.segments ?? 1} segment(s), flags ${flagsSaid(ad.flags)}${forRequest}: ${decision}${meanwhile}`, {
      link: this.idHex,
      resource: toHex(ad.hash),
    });
  }

  // ---- Resources (§10) ------------------------------------------------------

  // What the web client takes (§10.10): encrypted Resources; compressed ones
  // only with a decompressor (the Endpoint's `decompress`, null today); none
  // with metadata. Gives why a Resource is not taken, or null.
  _notTakenBecause(ad) {
    if (!(ad.flags & ResourceFlag.ENCRYPTED)) return 'it is not encrypted';
    if (ad.flags & ResourceFlag.COMPRESSED && !this.endpoint.decompress) return 'it is compressed, and the browser does not unpack bzip2';
    if (ad.flags & ResourceFlag.METADATA) return 'it carries metadata';
    return null;
  }

  // A Resource the web client does not take is refused, and said once (a
  // dropped packet must never go unnoticed): which link, and for a
  // response which request it answers. Said again for no advertisement of the
  // same Resource that comes again.
  async _refuseNotTaken(ad, reason, kind, request = null) {
    const hex = toHex(ad.hash);
    if (!this._refusalsSaid.has(hex)) {
      if (this._refusalsSaid.size >= 256) this._refusalsSaid.clear();
      this._refusalsSaid.add(hex);
      const answering = request ? `, the response to the request ${request.idHex} for ${request.path},` : '';
      this.endpoint.log('warn', `a ${kind} Resource${answering} on link ${this.idHex} was refused: ${reason} (§10.10)`, {
        link: this.idHex,
        resource: hex,
        size: ad.dataSize,
        flags: ad.flags,
        ...(request ? { request: request.idHex, path: request.path } : {}),
      });
    }
    return this._refuse(ad.hash);
  }

  async _refuse(hash) {
    try {
      await this._sendEncrypted(Context.RESOURCE_REJECT, hash);
    } catch (error) {
      this.endpoint.log('warn', 'a Resource refusal could not be sent', { link: this.idHex, error: String(error) });
    }
  }

  // §10.9: request, response, or ordinary, decided in that order.
  async _onAdvertisement(plaintext) {
    // §10.3: an advertisement that opens but is not a map of all eleven keys,
    // or names a transfer of more than 3 × 1,048,575 bytes, closes the link:
    // the other end is broken, and nothing more on the link can be trusted.
    const ad = decodeAdvertisement(plaintext);
    if (!ad) {
      this.endpoint.log('warn', 'a Resource advertisement that cannot be read closes the link', { link: this.idHex });
      return this._close('invalid', 'a Resource advertisement that cannot be read');
    }
    if (ad.transferSize > MAX_ADVERTISED) {
      this.endpoint.log('warn', 'a Resource advertised as larger than 3 × 1,048,575 bytes closes the link', { link: this.idHex });
      return this._close('invalid', 'a Resource advertised as too large');
    }
    const hex = toHex(ad.hash);
    if (this._incoming.has(hex) || this._judging.has(hex)) return; // advertised again
    if (ad.segment > 1) {
      const transfer = this._transfers.get(toHex(ad.originalHash));
      if (!transfer || transfer.state !== 'between-segments' || ad.segment !== transfer.nextSegment) {
        return this._sayAdvertisement(ad, `segment ${ad.segment}, for no transfer waiting for it here: ignored`, 'warn');
      }
      return this._take(ad, transfer);
    }
    const isRequest = ad.requestId !== null && (ad.flags & ResourceFlag.REQUEST) !== 0;
    const isResponse = !isRequest && ad.requestId !== null && (ad.flags & ResourceFlag.RESPONSE) !== 0;
    if (isRequest) {
      if (!this._hasHandlers()) return;
      if (ad.dataSize > this.maxRequestSize) return this._refuse(ad.hash);
      const notTaken = this._notTakenBecause(ad);
      if (notTaken) return this._refuseNotTaken(ad, notTaken, 'request');
      return this._take(ad, new IncomingTransfer(this, ad, 'request', null));
    }
    if (isResponse) {
      const request = this._requests.get(toHex(ad.requestId));
      if (!request || request.done) {
        return this._sayAdvertisement(ad, `it ${this._answersSaid(ad.requestId)}: ignored`, 'warn');
      }
      if (ad.dataSize > request.maxResponseSize) {
        this._sayAdvertisement(ad, `refused, over the ${request.maxResponseSize} bytes the request for ${request.path} takes`, 'warn');
        await this._refuse(ad.hash);
        request._begins();
        return request._fail('too-large', `the response of ${ad.dataSize} bytes is over the ${request.maxResponseSize} the request takes`);
      }
      const notTaken = this._notTakenBecause(ad);
      if (notTaken) {
        await this._refuseNotTaken(ad, notTaken, 'response', request);
        request._begins();
        return request._fail('refused', `the response came as a Resource the browser does not take: ${notTaken}`);
      }
      this._sayAdvertisement(ad, `taken, as the response to the request for ${request.path}`);
      request._begins();
      request.transfer = new IncomingTransfer(this, ad, 'response', request);
      return this._take(ad, request.transfer);
    }
    // One that names a request, but is marked neither request nor response,
    // is ordinary data below: said, as it may have been meant as a response.
    if (ad.requestId !== null) this._sayAdvertisement(ad, 'it names a request but is marked neither request nor response, so it is taken as ordinary data, or not, as the link takes those', 'warn');
    const policy = this.resources;
    if (policy === 'all') {
      const notTaken = this._notTakenBecause(ad);
      if (notTaken) return this._refuseNotTaken(ad, notTaken, 'data');
      return this._take(ad, new IncomingTransfer(this, ad, 'data', null));
    }
    if (typeof policy !== 'function') {
      // 'none': the advertisement is ignored, and said while a request waits.
      return this._sayAdvertisement(ad, 'ordinary data, which this link does not take: ignored', 'warn');
    }
    this._judging.add(hex);
    const offer = { size: ad.dataSize, hash: ad.hash, segments: ad.segments, flags: ad.flags, link: this };
    Promise.resolve()
      .then(() => policy(offer))
      .then(
        (take) =>
          this.endpoint._background('taking a Resource', async () => {
            this._judging.delete(hex);
            if (!this.isUp || this._incoming.has(hex)) return;
            if (!take) return this._refuse(ad.hash);
            const notTaken = this._notTakenBecause(ad);
            if (notTaken) return this._refuseNotTaken(ad, notTaken, 'data');
            return this._take(ad, new IncomingTransfer(this, ad, 'data', null));
          }),
        (error) => {
          this._judging.delete(hex);
          this.endpoint.log('error', 'the Resource judge threw', { error: String(error) });
        },
      );
  }

  async _take(ad, transfer) {
    if (ad.segment === 1) {
      this._transfers.set(transfer.originalHashHex, transfer);
    } else {
      transfer.state = 'receiving';
      if (transfer.request) transfer.request._nextSegment();
    }
    const resource = new IncomingResource(this, ad, transfer);
    transfer.current = resource;
    this._incoming.set(resource.hashHex, resource);
    transfer._progress(0);
    if (ad.segment === 1 && transfer.kind === 'data') this.emit('resource', transfer);
    await resource._requestParts();
  }

  async _resourceSegmentComplete(resource, data) {
    const transfer = resource.transfer;
    const whole = transfer._segmentComplete(resource, data);
    if (whole === null) return;
    if (transfer.kind === 'request') return this._onRequest(whole, await truncatedHash(whole));
    if (transfer.kind === 'response') return transfer.request._answered(whole);
  }

  // ---- keepalive, stale and close (§8.7) -----------------------------------

  _lastHeard() {
    return Math.max(this._lastInbound ?? -Infinity, this._lastProof ?? -Infinity, this.cameUpAt ?? -Infinity);
  }

  _pingDue() {
    const k = this.keepalive;
    const quiet = Math.min(this._lastHeard() + k, (this._lastSent ?? -Infinity) + k);
    return Math.max(quiet, (this._lastPing ?? -Infinity) + k);
  }

  _nextDue() {
    if (!this.isUp) return null;
    let due = this.state === LinkState.ACTIVE ? this._lastHeard() + this.staleTime : this._staleSince + 4 * this.rtt + 5;
    if (this.role === 'initiator') due = Math.min(due, this._pingDue());
    return due;
  }

  // One timer per link, set for the earliest thing due. Activity pushes due
  // times later; the timer then finds nothing due and sets itself again.
  _schedule() {
    const due = this._nextDue();
    if (due === null) return;
    if (this._timer && this._timerDue <= due) return;
    if (this._timer) this._timer.cancel();
    this._timerDue = due;
    const wait = Math.max(0, due - this.endpoint.clock.now());
    this._timer = this.endpoint._after(wait, 'a link keepalive', () => this._tick());
  }

  async _tick() {
    this._timer = null;
    this._timerDue = null;
    if (!this.isUp) return;
    const now = this.endpoint.clock.now();
    if (this.state === LinkState.ACTIVE && now - this._lastHeard() >= this.staleTime) {
      this.state = LinkState.STALE;
      this._staleSince = now;
      this.emit('stale', this);
      if (this.role === 'initiator') await this._ping(now); // one more ping as it goes stale
    } else if (this.state === LinkState.STALE && now >= this._staleSince + 4 * this.rtt + 5) {
      return this._close('timeout', 'the link went stale and stayed stale');
    }
    if (this.role === 'initiator' && this.isUp && now >= this._pingDue()) await this._ping(now);
    this._schedule();
  }

  async _ping(now) {
    this._lastPing = now;
    await this._sendPlain(Context.KEEPALIVE, Uint8Array.of(0xff), { quiet: true });
  }

  // ---- the end ------------------------------------------------------------

  // §8.8: a closed link fails every request waiting on it and every Resource
  // it carries, and forgets its keys.
  _teardown(code, reason, { byThisEnd = false } = {}) {
    if (this.state === LinkState.CLOSED) return;
    const wasUp = this.cameUpAt !== null;
    this.state = LinkState.CLOSED;
    this.closeReason = { code, reason, byThisEnd };
    if (this._timer) this._timer.cancel();
    if (this._deadline) this._deadline.cancel();
    this._timer = this._deadline = null;
    if (this._watch) this._watch.cancel();
    this._watch = null;
    if (this._keySearch) this._keySearch.abort();
    this._keySearch = null;
    if (this.idHex && this.endpoint._links.get(this.idHex) === this) this.endpoint._links.delete(this.idHex);
    this.endpoint._forgetOutbound(this._requestHash);
    const error = new ReticulumError('closed', `the link closed: ${reason}`);
    for (const request of [...this._requests.values()]) request._fail('closed', error.message);
    for (const resource of [...this._outgoing.values()]) resource._fail('closed', error.message);
    for (const transfer of [...this._transfers.values()]) transfer._fail(error);
    for (const resource of [...this._incoming.values()]) resource._fail('closed', error.message, { quiet: true });
    for (const sent of this._sent.values()) sent._fail('closed', error.message);
    this._requests.clear();
    this._outgoing.clear();
    this._transfers.clear();
    this._incoming.clear();
    this._sent.clear();
    this._key = null;
    this._x25519 = null;
    this._ed25519 = null;
    this.emit('closed', { code, reason, byThisEnd });
    if (!wasUp) this._rejectEstablished(new ReticulumError(code, reason));
  }
}
