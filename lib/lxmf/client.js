// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The web client's LXMF client (LXMF_BEHAVIOUR.md §3, §4, §6, §7, §8, §10),
// on the browser's Reticulum endpoint: its own `lxmf.delivery` address, the
// three ways to send, receiving with the privacy filter first, proofs,
// tickets, the seen hashes, delivery notifications, announcing, and the
// propagation node (uploads and `/get`).

import { concat, equal, fromHex, toHex } from '../reticulum/bytes.js';
import { Emitter } from '../reticulum/emitter.js';
import { ReticulumError } from '../reticulum/errors.js';
import { nameHashOf } from '../reticulum/names.js';
import { LINK_MDU } from '../reticulum/packet.js';
import * as msgpack from '../reticulum/msgpack.js';
import { deliveryAppData, readDeliveryAppData, readPropagationAppData } from './announce_data.js';
import { ANNOUNCES_IN_A_ROW, AnnounceRecord } from './announce_record.js';
import { Field, isDeliveryNotification, lxmfTicketOf, newNotificationTicket, notificationTicketOf } from './fields.js';
import { ADDRESS_LENGTH, HEADER_LENGTH, Validity, keyedAsPhones, packMessage, readMessage, sourceOf, validityOf, withStamp } from './message.js';
import { StampMaker } from './stamp_maker.js';
import { PROPAGATION_STAMP_ROUNDS, STAMP_LENGTH, ticketStamp } from './stamps.js';
import { MAX_NESTING, PayloadRefused } from './payload.js';
import {
  DELIVERY_LIMIT_BYTES,
  GET_PATH,
  getOneRequest,
  isUploadRefusal,
  listRequest,
  lxmfData,
  openLxmfData,
  packUpload,
  purgeRequest,
  readGetAnswer,
  stampCostFor,
  UPLOAD_COST,
  transientIdOf,
} from './propagation.js';

/** §10: how many message hashes and transient ids are kept, across reloads. */
export const KEPT = 2000;
/** Our rule (§4.1): look whether an announce is due on each registration, then every 300 seconds while the exchange is up. */
export const ANNOUNCE_LOOK_SECONDS = 300;
/** The path of the RFed node's pushes on its link (RFed's standard, §7.5). */
export const PUSH_PATH = '/lxmf/delivery';
// What becomes of a pushed message that the web client then holds (§7.5).
// The outcomes of a received message after which the web client holds it (§7.5).
const HOLDS = new Set(['held already', 'kept', 'notification', 'seen', 'filtered', 'refused', 'refused whole']);

/** Our rule (§6.3): the propagated copy goes when no proof has come within 5 s, or 1 s for a contact known to be unreachable. */
export const PROPAGATE_AFTER_SECONDS = 5;
export const PROPAGATE_AFTER_UNREACHABLE_SECONDS = 1;
/** Our rule (§6.4, a route first): an announce of the recipient that came less than 60 minutes ago says there is a route to it; once its path is asked for, the client waits 15 s for one. */
export const ROUTE_KNOWN_SECONDS = 3600;
export const ROUTE_WAIT_SECONDS = 15;
/** §8.4: a recipient's stamp cost is forgotten 45 days after the announce that told it. */
export const STAMP_COST_SECONDS = 45 * 86400;

/** A key-value store kept in memory; the application gives one kept across reloads (`get`, `set`, both async). */
export function memoryStore() {
  const values = new Map();
  return {
    async get(key) {
      return values.has(key) ? structuredClone(values.get(key)) : null;
    },
    async set(key, value) {
      values.set(key, structuredClone(value));
    },
  };
}

// The newest `limit` strings, in order, kept under one key of the store.
class KeptSet {
  constructor(store, key, limit) {
    this.store = store;
    this.key = key;
    this.limit = limit;
    this.items = new Set();
  }

  async load() {
    const saved = await this.store.get(this.key);
    if (Array.isArray(saved)) for (const item of saved.slice(-this.limit)) this.items.add(item);
  }

  has(item) {
    return this.items.has(item);
  }

  async add(item) {
    if (this.items.has(item)) return;
    this.items.add(item);
    while (this.items.size > this.limit) this.items.delete(this.items.values().next().value);
    await this.store.set(this.key, [...this.items]);
  }
}

/**
 * A message being sent. `state`: queued (also while it waits for a route,
 * §6.4), sending, sent (the propagation node took it), delivered, failed.
 * `delivered` settles when the recipient proves it (or its delivery
 * notification comes), or fails. While it goes directly as a Resource,
 * `resource` is that Resource. Each step of a Resource that carries it,
 * directly or as its upload to the propagation node, is a `progress` event
 * (`{ sent, total, method }`, in parts; method 'direct' or 'propagated').
 * `uploading` is set once its upload to the node was handed to the link: a
 * failure before that never reached the node.
 *
 * `stamping` is `{ cost, for }` while a stamp that takes work is being made
 * for it, or waits its turn: `for` is 'recipient' (§8.4, before the message
 * goes) or 'node' (§8.3, before its upload to the propagation node); null
 * otherwise. Each such stamp is a `stamping` event (that object) when it is
 * asked for, then a `stamped` event (the same) once it is made; one that is
 * never made ends with the send's `failed`. Once its work starts (the stamps
 * before it in line made, §8.5), it gets `started`, the time (ms since the
 * epoch), and is a `stamp-started` event (the same object).
 *
 * `went` lists the ways the message has been handed to the network, as each
 * one is (a `going` event, with the way: 'opportunistic', 'direct' or
 * 'propagated'), just before its packet, its Resource or its upload is
 * handed to the endpoint or the link. Before that it has not left this
 * device; after it, it may have (LXMF_BEHAVIOUR.md §11.1).
 */
export class OutgoingMessage extends Emitter {
  constructor(message) {
    super();
    this.message = message;
    this.state = 'queued';
    this.methods = [];
    this.went = [];
    this.resource = null;
    this.uploading = false;
    this.sentToNode = false;
    this.delivered = new Promise((resolve, reject) => {
      this._resolve = resolve;
      this._reject = reject;
    });
    this.delivered.catch(() => {});
    // §8.4: settles once the message's stamp, if it takes one, is on it and
    // its send starts; rejects when it fails first (a cancelled stamp).
    this.ready = new Promise((resolve, reject) => {
      this._readyResolve = resolve;
      this._readyReject = reject;
    });
    this.ready.catch(() => {});
    this.stamping = null;
    this._leaveStamp = null; // §8.4: this send no longer waits for its message stamp
    this._stopStamp = null; // §8.3: stops the work on its upload's stamp
    this._awaitsRoute = false; // §6.4: its direct attempt has not gone, for want of a route
    this._stampForRoute = null; // §8.4: makes the stamp that the announce bringing that route asks for
  }

  get done() {
    return this.state === 'delivered' || this.state === 'failed';
  }

  _deliveredBy(how) {
    if (this.done) return;
    this.state = 'delivered';
    this.deliveredBy = how;
    this.emit('delivered', how);
    this._resolve(how);
  }

  _sent() {
    if (this.done) return;
    this.sentToNode = true;
    if (this.state !== 'delivered') this.state = 'sent';
    this.emit('sent');
  }

  _ready() {
    this._readyResolve(this.message);
  }

  // About to be handed to the network, the way `method`.
  _going(method) {
    if (this.done) return;
    this.went.push(method);
    this.emit('going', method);
  }

  // A stamp that takes work is asked for (`stamping`), and made.
  _stampAsked(cost, kind, { later = false } = {}) {
    const stamping = { cost, for: kind };
    this.stamping = stamping;
    if (later) queueMicrotask(() => this.stamping === stamping && this.emit('stamping', stamping));
    else this.emit('stamping', stamping);
  }

  _stampMade() {
    const stamping = this.stamping;
    this.stamping = null;
    if (stamping) this.emit('stamped', stamping);
  }

  // §8.5: the work on the stamp `stamping` started at `at`; nothing when
  // this send no longer waits for that stamp.
  _stampStarted(stamping, at) {
    if (this.done || this.stamping !== stamping) return;
    stamping.started = at;
    this.emit('stamp-started', stamping);
  }

  _failed(error) {
    if (this.done) return;
    this.state = 'failed';
    this.stamping = null;
    this.error = error;
    this._readyReject(error);
    this.emit('failed', error);
    this._reject(error);
  }

  /**
   * Stops a send that has not gone: one whose message stamp is still being
   * made (§8.4: the work stops, and the message is not sent), one that waits
   * for a route (§6.4), or a propagated upload still being made ready (its
   * link to the node, its stamp, whose work stops), which stops before it is
   * handed to the link.
   * The message fails 'cancelled'. Nothing already handed on is taken back.
   * True when it was stopped.
   */
  cancel(why = 'the send was cancelled') {
    if (this.done || this.uploading) return false;
    this._cancelled = why;
    if (this._stopStamp) this._stopStamp(why);
    if (this.state === 'queued' || this.state === 'stamping' || this._awaitsRoute) {
      if (this._leaveStamp) this._leaveStamp(why);
      this._failed(new ReticulumError('cancelled', why));
    }
    return true;
  }
}

// An address as bytes, or as hex.
const hexOf = (hash) => (typeof hash === 'string' ? hash.toLowerCase() : toHex(hash));

const keepAll = () => 'source';
const acceptAll = () => true;

/**
 * Options: `endpoint` (an Endpoint), `identity` (the user's, with its private
 * key), `store` (`{ get(key), set(key, value) }`, async; kept across reloads),
 * `filter` (the privacy filter, §7.4: `({ source, sourceHex, method, peekFields
 * })` gives 'source' to keep the source, 'group' to let a Group message in, or
 * false to drop it), `accept` (`({ message, validity, method, kept })` gives
 * false to refuse a message before its proof), `displayName` (the Announce
 * Display Name; empty by default).
 *
 * Events: `message` (`{ message, validity, method, transientId }`), `node`
 * (the propagation node's announced costs), `notification` (a delivery
 * notification for a message sent), `peer` (another delivery address
 * announced: `{ hash, hashHex, displayName, stockDisplayName, stampCost,
 * distro }`, the name read as the web client reads it and as stock does).
 */
export class LxmfClient extends Emitter {
  constructor({ endpoint, identity, store = memoryStore(), filter = keepAll, accept = acceptAll, displayName = null, stamps = null, nodeStamps = null, maxStampCost = Infinity, uploadCost = UPLOAD_COST }) {
    super();
    this.endpoint = endpoint;
    this.identity = identity;
    this.store = store;
    this.filter = filter;
    this.accept = accept;
    this.displayName = displayName;
    this.announced = new AnnounceRecord(store, 'lxmf.announce_record');
    this.log = endpoint.log;
    this.delivery = null;
    this.address = null;
    this.addressHex = null;
    this.seen = new KeptSet(store, 'lxmf.seen', KEPT);
    this.held = new KeptSet(store, 'lxmf.held', KEPT);
    this.tickets = {};
    this.stampCosts = {}; // §8.4: delivery address hex -> { cost, at }
    // §8.4: message stamps that take work, one at a time, off the page where
    // it can; §8.3: the propagation node's, the same way, in a line of their
    // own, so that a long message stamp never holds an upload back.
    const maker = () => new StampMaker({ random: endpoint.random, log: (level, line) => this.log(level, line, {}) });
    this.stamps = stamps || maker();
    this.nodeStamps = nodeStamps || maker();
    this._stampsOf = new Map(); // message hash hex -> its stamp while it is made
    // The highest cost a stamp of work is made at unless a send says more;
    // the application sets it (none by default, as §8.4 has none).
    this.maxStampCost = maxStampCost;
    this.uploadCost = uploadCost; // §8.3: the least an upload is stamped at
    this.node = null; // { hash, hashHex, stampCost, flexibility }
    this._waiting = new Map(); // notification ticket -> the sends of its message, a Set of OutgoingMessage
    this._links = new Map(); // destination hash hex -> Link the client opened
    this._routes = new Map(); // destination hash hex -> the wait for a route to it (_askRoute)
    this._nodeLink = null;
    this._uploads = Promise.resolve();
    this._fetching = null;
    this._announceTimer = null;
    this._announcing = Promise.resolve(); // announces and looks go one at a time, in order
    this._receiving = Promise.resolve(); // received messages are handled one at a time, in order
    this._work = new Set();
  }

  // Work in flight, so that a caller (a test) can wait until the client is idle.
  _track(promise) {
    this._work.add(promise);
    const done = () => this._work.delete(promise);
    promise.then(done, done);
    return promise;
  }

  /** Settles once nothing the client started is in flight. A send that waits for a route (§6.4) does not count. */
  async idle() {
    while (this._work.size) await Promise.allSettled([...this._work]);
  }

  // One received message at a time, in the order they came, so that two
  // copies of one message cannot both pass the seen hashes.
  _inOrder(what, fn) {
    const run = this._receiving.then(fn);
    this._receiving = run.catch((error) => this.log('error', `${what} failed`, { error: String(error && error.stack ? error.stack : error) }));
    return this._track(this._receiving);
  }

  onListenerError(name, error) {
    this.log('error', `a listener for "${name}" threw`, { error: String(error && error.stack ? error.stack : error) });
  }

  /** Adds the user's `lxmf.delivery` (with ratchets, §3) and loads what is kept (§10). */
  async start() {
    const store = this.store;
    const ratchets = {
      async load() {
        const hex = await store.get('lxmf.ratchets');
        return typeof hex === 'string' ? fromHex(hex) : null;
      },
      async save(bytes) {
        await store.set('lxmf.ratchets', toHex(bytes));
      },
    };
    await Promise.all([this.seen.load(), this.held.load(), this.announced.load()]);
    this.tickets = (await store.get('lxmf.tickets')) || {};
    this.stampCosts = (await store.get('lxmf.stamp_costs')) || {};
    this.node = (await store.get('lxmf.node')) || null;
    this.delivery = await this.endpoint.addDestination(this.identity, 'lxmf.delivery', {
      ratchets,
      acceptLinks: true,
      // §7.2: a Resource carrying a message is taken up to LXMF's delivery limit.
      resources: (offer) => offer.size <= DELIVERY_LIMIT_BYTES,
    });
    this.address = this.delivery.hash;
    this.addressHex = this.delivery.hashHex;
    this._propagationNameHash = toHex(await nameHashOf('lxmf.propagation'));
    this._deliveryNameHash = toHex(await nameHashOf('lxmf.delivery'));
    this.delivery.on('packet', (packet) => this._onOpportunistic(packet));
    this.delivery.on('link', (link) => this._watchDeliveryLink(link));
    this.endpoint.on('announce', (announce) => this._onAnnounce(announce));
    return this;
  }

  // ---- announcing (§4.1) ----------------------------------------------------

  /**
   * Announces `[name or nil, nil, []]`, due or not: never compressed for,
   * asking no stamp. It counts in the record as any other.
   */
  announce() {
    return this._announceInTurn(() => this._announce(this._nextAnnounce(this.endpoint.interface)));
  }

  /**
   * Our rule (§4.1): announces on `postInterface`, the endpoint's, when an
   * announce is due and the limit lets it go. Gives the bytes sent, or null
   * when none went out.
   */
  announceIfDue(postInterface) {
    return this._announceInTurn(async () => {
      const next = this._nextAnnounce(postInterface);
      if (next.interfaceId === null) return null; // not registered
      const { why, wait } = await this.announced.look(next, this.endpoint.clock.now());
      if (why === null) return null;
      if (wait > 0) {
        this.log('info', `an announce is due (${why}) and waits ${Math.ceil(wait / 60)} min: ${ANNOUNCES_IN_A_ROW} went out in a row`, {});
        return null;
      }
      return this._announce(next);
    });
  }

  /**
   * Our rule (§4.1): looks whether an announce is due each time the exchange
   * registers with the PHP node, then every 300 seconds while it is up.
   */
  announceWith(postInterface) {
    const look = () => this.announceIfDue(postInterface).catch((error) => this.log('warn', `an announce failed: ${error.message}`, {}));
    const restart = () => {
      if (this._announceTimer) this._announceTimer.cancel();
      const tick = () => {
        this._announceTimer = null;
        if (!postInterface.isUp) return;
        look();
        this._announceTimer = this.endpoint.clock.after(ANNOUNCE_LOOK_SECONDS, tick);
      };
      this._announceTimer = this.endpoint.clock.after(ANNOUNCE_LOOK_SECONDS, tick);
    };
    postInterface.on('registered', () => {
      look();
      restart();
    });
    postInterface.on('up', () => {
      if (!this._announceTimer) restart();
    });
    postInterface.on('down', () => {
      if (this._announceTimer) this._announceTimer.cancel();
      this._announceTimer = null;
    });
  }

  // One at a time, so that the second of two looks at once finds the announce of the first.
  _announceInTurn(fn) {
    const turn = this._announcing.then(fn);
    this._announcing = turn.catch(() => {});
    return this._track(turn);
  }

  // The announce that would go out on `postInterface` now, as the record has it.
  _nextAnnounce(postInterface) {
    return {
      destination: this.addressHex,
      interfaceId: postInterface?.interfaceId ?? null,
      appData: toHex(deliveryAppData(this.displayName)),
      stamped: this.delivery.stamp !== null,
    };
  }

  async _announce(next) {
    const appData = fromHex(next.appData);
    const note = (fn) => this._announceInTurn(fn).catch((error) => this.log('warn', `what became of an announce was not noted: ${error.message}`, {}));
    const raw = await this.delivery.announce(appData, {
      onCarried: () => {
        const { interfaceId } = this.endpoint.interface;
        note(() => this.announced.carried(next, interfaceId ?? null));
      },
      onLost: () => note(() => this.announced.lost(next)),
    });
    // What went out, as a stamp may have been made since the look: the stamp's extension comes after the app data (R§13.2).
    next.stamped = !equal(raw.subarray(-appData.length), appData);
    await this.announced.went(next, this.endpoint.clock.now());
    return raw;
  }

  // ---- the propagation node (§4.2) -----------------------------------------

  /** The propagation node this client uses (its `lxmf.propagation` hash): the RFed node. */
  async setPropagationNode(hash) {
    const hashHex = toHex(hash);
    if (!this.node || this.node.hashHex !== hashHex) {
      this.node = { hashHex, stampCost: null, flexibility: null };
      await this.store.set('lxmf.node', this.node);
    }
    if (this._nodeLink && this._nodeLink.remote && this._nodeLink.remote.hashHex !== hashHex) {
      this._nodeLink.close().catch(() => {});
      this._nodeLink = null;
    }
  }

  async _onAnnounce(announce) {
    if (toHex(announce.nameHash) === this._deliveryNameHash) {
      const hashHex = toHex(announce.destinationHash);
      if (hashHex === this.addressHex) return;
      const data = readDeliveryAppData(announce.appData, { address: announce.destinationHash });
      await this._noteStampCost(hashHex, data.stampCost);
      this.emit('peer', { hash: announce.destinationHash, hashHex, displayName: data.displayName, stockDisplayName: data.stockDisplayName, stampCost: data.stampCost, distro: data.distro });
      return;
    }
    if (!this.node || toHex(announce.destinationHash) !== this.node.hashHex) return;
    if (toHex(announce.nameHash) !== this._propagationNameHash) return;
    const data = announce.appData ? readPropagationAppData(announce.appData) : null;
    if (!data) return;
    this.node = { ...this.node, stampCost: data.stampCost, flexibility: data.flexibility };
    await this.store.set('lxmf.node', this.node);
    this.emit('node', { ...this.node, name: data.name });
  }

  // ---- sending (§6) ----------------------------------------------------------

  /**
   * Makes a message to `to` (an `lxmf.delivery` hash). With `notify` (a
   * contact, the default), field 0c carries a new delivery-notification
   * ticket (§9, Our rule).
   */
  async compose({ to, content = '', title = '', fields = new Map(), notify = true, timestamp = null }) {
    const all = new Map(fields);
    if (notify) all.set(Field.TICKET, newNotificationTicket(this.endpoint.random));
    return packMessage({
      source: this.identity,
      destinationHash: to,
      sourceHash: this.address,
      timestamp: timestamp ?? this.endpoint.clock.now(),
      title,
      content,
      fields: all,
    });
  }

  /**
   * Sends a message. `method`: 'opportunistic', 'direct', 'propagated', or
   * 'auto' (the web client's plan, §6.4 and §6.3): opportunistically up to
   * 287 bytes of content, otherwise directly; a propagated copy goes at once
   * when that fails, or when no proof has come within 5 s (1 s with
   * `unreachable`); a message to a Distro Address goes only through the node,
   * at once. What goes opportunistically or directly waits for a route to the
   * recipient first (§6.4, _onceRouted); with none, it fails 'no-route'.
   *
   * §8.4: first the message gets its stamp, unless it has one already or
   * `stamp` is null (decided on before: none). The send, with its waits,
   * starts once the stamp is on it (`outgoing.ready`), and the method is
   * chosen with the stamp counted: a message asked to go opportunistically
   * goes directly when its stamp takes it past 287 bytes of content. A
   * stamp of work above `maxStampCost` (the client's unless given) is not
   * made: the send fails at once, 'stamp-cost', and nothing goes. A
   * recipient not heard before says what it asks in the announce that brings
   * the route to it, so a message that waited for one gets its stamp then.
   */
  send(message, { method = 'auto', unreachable = false, stamp = undefined, maxStampCost = this.maxStampCost } = {}) {
    const outgoing = new OutgoingMessage(message);
    const ticket = notificationTicketOf(message.fields);
    if (ticket) this._waiting.set(ticket, (this._waiting.get(ticket) ?? new Set()).add(outgoing));
    const fail = (error) => outgoing._failed(error);
    // Started here, so that stamps that take work are made in the order the
    // messages were sent.
    const stamped = this._stampFor(outgoing, stamp, maxStampCost);
    outgoing._stampForRoute = () => this._stampFor(outgoing, stamp, maxStampCost);
    const run = async () => {
      await stamped;
      if (outgoing.done) return;
      outgoing._ready();
      if (method === 'propagated') return this._propagate(outgoing).catch(fail);
      if (method === 'auto') return this._auto(outgoing, unreachable);
      const go = () => (method === 'opportunistic' && outgoing.message.representation === 'opportunistic' ? this._opportunistic(outgoing, fail) : this._direct(outgoing, fail));
      return this._onceRouted(outgoing, go, fail);
    };
    this._track(run().catch(fail));
    return outgoing;
  }

  // ---- stamps (§8.4) ----------------------------------------------------------

  /**
   * The stamp cost the delivery address `hash` (bytes or hex) asks (§8.4): from its latest
   * delivery announce, 1 to 254, for 45 days after the announce that told
   * it; null when it asks none.
   */
  costAskedBy(hash) {
    const asked = this.stampCosts[hexOf(hash)];
    if (!asked || this.endpoint.clock.now() - asked.at > STAMP_COST_SECONDS) return null;
    return asked.cost;
  }

  // §8.4: each delivery announce, path answers included, replaces what the
  // one before said, a nil included; anything but 1 to 254 asks none (stock
  // LXMF announces only 1 to 254). Kept across reloads; a cost goes 45 days
  // after the announce that told it.
  async _noteStampCost(hashHex, value) {
    const cost = Number.isInteger(value) && value >= 1 && value <= 254 ? value : null;
    const before = this.stampCosts[hashHex];
    if (cost === null && !before) return;
    const now = this.endpoint.clock.now();
    if (cost === null) delete this.stampCosts[hashHex];
    else this.stampCosts[hashHex] = { cost, at: now };
    for (const [h, c] of Object.entries(this.stampCosts)) if (now - c.at > STAMP_COST_SECONDS) delete this.stampCosts[h];
    await this.store.set('lxmf.stamp_costs', this.stampCosts);
  }

  // §8.4: the stamp `outgoing`'s message goes with. A ticket from the
  // recipient comes first, made at once, whatever the cost; otherwise the
  // work at the cost the recipient asks now (StampMaker: one at a time, in
  // the order asked), unless that is above `maxStampCost`: then none is
  // made, and the send fails 'stamp-cost'; otherwise none. Two sends of one
  // message while its stamp is made share it, and its work stops only when
  // every send waiting for it was cancelled. Settles once the stamp is on
  // the message; rejects 'cancelled' when its work was stopped.
  _stampFor(outgoing, decided, maxStampCost = this.maxStampCost) {
    const message = outgoing.message;
    if (message.stamp || decided === null) return Promise.resolve();
    let making = this._stampsOf.get(message.hashHex);
    if (!making) {
      const ticket = this.ticketFor(message.destinationHash);
      const cost = ticket ? null : this.costAskedBy(message.destinationHash);
      if (cost && cost > maxStampCost) {
        outgoing.stampCostAsked = cost;
        this.log('info', `a stamp of cost ${cost} is above the most made (${maxStampCost}): the message is not sent`, { message: message.hashHex });
        return Promise.reject(new ReticulumError('stamp-cost', `the recipient asks for a stamp of cost ${cost}, above the highest set here (${maxStampCost})`));
      }
      if (ticket) making = { kind: 'ticket', done: ticketStamp(ticket.ticket, message.hash) };
      else if (cost) making = { kind: 'work', cost, waiting: new Set(), ...this.stamps.make(message.hash, cost) };
      else return Promise.resolve();
      this._stampsOf.set(message.hashHex, making);
      const forget = () => {
        if (this._stampsOf.get(message.hashHex) === making) this._stampsOf.delete(message.hashHex);
      };
      making.done.then(forget, forget);
      if (making.kind === 'work') this.log('info', `a stamp of cost ${cost} is being made before the message goes`, { message: message.hashHex });
    }
    if (making.kind === 'work') {
      making.waiting.add(outgoing);
      outgoing.state = 'stamping';
      outgoing._leaveStamp = (why) => {
        making.waiting.delete(outgoing);
        if (!making.waiting.size) making.cancel(why);
      };
      // Told once send() has returned, so its caller hears it; when its
      // work starts, after that (§8.5).
      outgoing._stampAsked(making.cost, 'recipient', { later: true });
      const stamping = outgoing.stamping;
      making.started.then((at) => outgoing._stampStarted(stamping, at), () => {});
    }
    return making.done.then((stamp) => {
      outgoing._leaveStamp = null;
      if (outgoing.done) return;
      outgoing.message = withStamp(message, stamp);
      outgoing._stampMade();
    });
  }

  _recipient(hash) {
    const known = this.endpoint.known(hash);
    if (!known) throw new ReticulumError('unknown-destination', 'no public key is known for the recipient');
    return known;
  }

  // Whether the last announce known of `hash` says it is a Distro Address (§4.1).
  _isDistro(hash) {
    const known = this.endpoint.known(hash);
    return Boolean(known && readDeliveryAppData(known.appData).distro);
  }

  // Our rule (§6.4, a route first): starts `go`, the direct attempt of
  // `outgoing`, at once when a route to the recipient is known, and otherwise
  // when an announce of it comes, unless the message was delivered or
  // cancelled meanwhile. `onFail` then hears that none came, or what `go`
  // throws. An announce that says the recipient is a Distro Address leaves
  // the message to the propagation node (§6.3). One that asks for a stamp
  // the message has not got gets it made first (§8.4).
  async _onceRouted(outgoing, go, onFail) {
    const hash = outgoing.message.destinationHash;
    const route = this._routeTo(hash);
    if (!route) return go();
    outgoing.state = 'queued';
    outgoing._awaitsRoute = true;
    route
      .then(async () => {
        if (!outgoing.done && this._isDistro(hash)) throw new ReticulumError('refused', 'the recipient is a Distro Address, reached only through the propagation node');
        if (!outgoing.done) await outgoing._stampForRoute();
        outgoing._awaitsRoute = false;
        if (!outgoing.done) this._track(go().catch(onFail));
      })
      .catch(onFail);
  }

  // Null when a route to `hash` is known: its last announce came less than 60
  // minutes ago, or a link to it is up. Otherwise the wait for one, which
  // everything that goes to this recipient meanwhile shares.
  _routeTo(hash) {
    const { hashHex, lastAnnounceAt } = this._recipient(hash);
    if (lastAnnounceAt !== null && this.endpoint.clock.now() - lastAnnounceAt < ROUTE_KNOWN_SECONDS) return null;
    if (this._links.get(hashHex)?.isUp) return null;
    if (!this._routes.has(hashHex)) this._routes.set(hashHex, this._askRoute(hash, hashHex));
    return this._routes.get(hashHex);
  }

  // Asks for the path to `hash` (R§6.4). Settles when an announce of it
  // comes, whatever brought that; rejects when the request cannot go, or
  // when no announce has come within 15 s.
  async _askRoute(hash, hashHex) {
    this.log('info', 'no route to a recipient is known: its path is asked for before anything goes to it', { destination: hashHex });
    let off;
    let timer;
    try {
      await new Promise((resolve, reject) => {
        off = this.endpoint.on('announce', ({ destinationHash }) => {
          if (toHex(destinationHash) === hashHex) resolve();
        });
        timer = this.endpoint.clock.after(ROUTE_WAIT_SECONDS, () =>
          reject(new ReticulumError('no-route', `no route to the recipient is known: no announce of it came within ${ROUTE_WAIT_SECONDS} s of asking for its path`)),
        );
        this.endpoint.requestPath(hash).catch(reject);
      });
    } finally {
      off();
      timer.cancel();
      this._routes.delete(hashHex);
    }
  }

  // §6.1: one packet; delivered when the recipient proves it. `onFail` hears
  // of a failure after the send (the packet reported lost).
  async _opportunistic(outgoing, onFail) {
    const message = outgoing.message;
    if (!outgoing.sentToNode) outgoing.state = 'sending';
    outgoing.methods.push('opportunistic');
    outgoing._going('opportunistic');
    const sent = await this.endpoint.send(message.destinationHash, message.withoutDestination);
    sent.proved.then(() => outgoing._deliveredBy('opportunistic'), () => {});
    sent.on('lost', (report) => {
      if (!report.abandoned) onFail(new ReticulumError('lost', 'the message packet was reported lost'));
    });
  }

  /**
   * Opens the delivery link to `hash` (an lxmf.delivery address whose key is
   * known), once a route to it is known (§6.4), or gives the one held, so a
   * direct message to it goes at once (§6.2). Resolves when the link is up.
   */
  async linkTo(hash) {
    await this._routeTo(hash);
    return this._linkTo(hash);
  }

  /** Closes the delivery link held to `hash`, if any: the next direct message opens a new one. */
  closeLinkTo(hash) {
    const hex = toHex(hash);
    const link = this._links.get(hex);
    if (!link) return Promise.resolve();
    this._links.delete(hex);
    return link.close();
  }

  async _linkTo(hash) {
    const hex = toHex(hash);
    const existing = this._links.get(hex);
    if (existing && existing.isUp) return existing;
    this._recipient(hash);
    const link = this.endpoint.openLink(hash);
    this._links.set(hex, link);
    link.on('closed', () => {
      if (this._links.get(hex) === link) this._links.delete(hex);
    });
    await link.established;
    return link;
  }

  // §6.2: over a link, as one packet or as a Resource (never compressed);
  // delivered when the recipient proves it. `onFail` hears of a failure
  // after the send (the link closed, the Resource failed); `onResource`, of
  // the Resource when the message goes as one.
  async _direct(outgoing, onFail, { onResource = null } = {}) {
    const message = outgoing.message;
    if (!outgoing.sentToNode) outgoing.state = 'sending';
    outgoing.methods.push('direct');
    const link = await this._linkTo(message.destinationHash);
    const delivered = () => outgoing._deliveredBy('direct');
    outgoing._going('direct');
    if (message.packed.length <= LINK_MDU) {
      const sent = await link.send(message.packed, { expectProof: true });
      sent.proved.then(delivered, onFail);
    } else {
      const resource = link.sendResource(message.packed);
      outgoing.resource = resource;
      resource.on('progress', (progress) => outgoing.emit('progress', { ...progress, method: 'direct' }));
      resource.done.then(delivered, onFail);
      if (onResource) onResource(resource);
    }
  }

  async _auto(outgoing, unreachable) {
    const message = outgoing.message;
    if (this._isDistro(message.destinationHash)) return this._propagate(outgoing).catch((e) => outgoing._failed(e)); // only through the node, at once
    let propagated = false;
    let directError = null;
    let propagateError = null;
    const propagate = (why) => {
      if (propagated || outgoing.done) return;
      if (!this.node) {
        if (directError) outgoing._failed(directError);
        return;
      }
      propagated = true;
      timer.cancel();
      this.log('info', `the propagated copy of a message goes: ${why}`, { message: message.hashHex });
      this._track(
        this._propagate(outgoing).catch((error) => {
          propagateError = error;
          this.log('warn', `the propagated copy could not go: ${error.message}`, { message: message.hashHex });
          if (directError) outgoing._failed(directError);
        }),
      );
    };
    // Our rule (§6.3): when no proof has come within 5 s (1 s for a contact
    // known to be unreachable), counted from when the send starts...
    const wait = unreachable ? PROPAGATE_AFTER_UNREACHABLE_SECONDS : PROPAGATE_AFTER_SECONDS;
    let timer = this.endpoint.clock.after(wait, () => propagate('no proof yet'));
    outgoing.once('delivered', () => timer.cancel());
    // ...except that while a direct Resource of the message is moving, only
    // time without progress counts: the wait starts again when the transfer
    // starts and at each step of it.
    const transferMoved = () => {
      if (propagated || outgoing.done) return;
      timer.cancel();
      timer = this.endpoint.clock.after(wait, () => propagate(`the direct transfer showed no progress for ${wait} s`));
    };
    const onResource = (resource) => {
      transferMoved();
      resource.on('progress', transferMoved);
    };
    // ...and at once when the direct attempt fails.
    const directFailed = (error) => {
      // The recipient takes no copy without that stamp either (§8.4).
      if (error.code === 'stamp-cost') return outgoing._failed(error);
      directError = error;
      if (propagateError || (!this.node && !propagated)) return outgoing._failed(error);
      propagate(`the direct attempt failed: ${error.message}`);
    };
    const go = () => (outgoing.message.representation === 'opportunistic' ? this._opportunistic(outgoing, directFailed) : this._direct(outgoing, directFailed, { onResource }));
    try {
      await this._onceRouted(outgoing, go, directFailed);
    } catch (error) {
      directFailed(error);
    }
  }

  // ---- through the propagation node (§6.3) ---------------------------------

  async _linkToNode() {
    if (!this.node) throw new ReticulumError('invalid', 'no propagation node is set');
    if (this._nodeLink && this._nodeLink.isUp) return this._nodeLink;
    const hash = fromHex(this.node.hashHex);
    if (!this.endpoint.known(hash)) throw new ReticulumError('unknown-destination', 'no public key is known for the propagation node');
    const link = this.endpoint.openLink(hash);
    this._nodeLink = link;
    link.on('closed', () => {
      if (this._nodeLink === link) this._nodeLink = null;
    });
    await link.established;
    await link.identify(this.identity); // §7.5: identified with the delivery identity
    return link;
  }

  /** Uploads one message at a time (Our rule, §6.3). */
  _propagate(outgoing) {
    outgoing.methods.push('propagated');
    const run = this._uploads.then(() => this._upload(outgoing));
    this._uploads = run.catch(() => {});
    return run;
  }

  // §6.3: the LXMF data, its stamp, the upload; sent to the node, which
  // proves it, or refuses it with [0xf5] and closes the link.
  async _upload(outgoing) {
    const message = outgoing.message;
    if (outgoing.state === 'queued') outgoing.state = 'sending';
    const recipient = this._recipient(message.destinationHash);
    // A send cancelled while it is made ready stops at the next step, before
    // anything is handed to the node (OutgoingMessage.cancel).
    const stopIfCancelled = () => {
      if (outgoing._cancelled) throw new ReticulumError('cancelled', outgoing._cancelled);
    };
    stopIfCancelled();
    const link = await this._linkToNode();
    stopIfCancelled();
    const data = await lxmfData(message, recipient.identity, { ratchet: recipient.currentRatchet(this.endpoint.clock.now()), random: this.endpoint.random });
    const transientId = await transientIdOf(data);
    outgoing.transientId = transientId;
    const stamp = await this._nodeStamp(outgoing, transientId, stampCostFor(this.node, this.uploadCost));
    stopIfCancelled();
    const upload = packUpload(this.endpoint.clock.now(), [concat(data, stamp)]);
    let settle;
    const answer = new Promise((resolve, reject) => {
      const offData = link.on('data', (packet) => {
        if (isUploadRefusal(packet.data)) done(new ReticulumError('refused', 'the propagation node refused the upload: its stamp is not good enough'));
      });
      const offClosed = link.on('closed', ({ reason }) => done(new ReticulumError('closed', `the link to the propagation node closed: ${reason}`)));
      const done = (error) => {
        offData();
        offClosed();
        if (error) reject(error);
        else resolve();
      };
      settle = done;
    });
    try {
      outgoing.uploading = true;
      outgoing._going('propagated');
      // Our rule (§6.3): one link packet whenever it fits the link MDU, otherwise a Resource.
      if (upload.length <= LINK_MDU) {
        const sent = await link.send(upload, { expectProof: true });
        sent.proved.then(() => settle(), (error) => settle(error));
      } else {
        const resource = link.sendResource(upload);
        resource.on('progress', (progress) => outgoing.emit('progress', { ...progress, method: 'propagated' }));
        resource.done.then(() => settle(), (error) => settle(error));
      }
    } catch (error) {
      settle(error);
    }
    await answer;
    outgoing._sent();
    return outgoing;
  }

  // §8.3: the stamp the node asks of an upload, made as message stamps are
  // (nodeStamps: one at a time, off the page where it can); at cost 0, 32
  // zero bytes. Cancelling the send stops its work.
  async _nodeStamp(outgoing, transientId, cost) {
    if (cost <= 0) return new Uint8Array(STAMP_LENGTH);
    const making = this.nodeStamps.make(transientId, cost, PROPAGATION_STAMP_ROUNDS);
    outgoing._stopStamp = (why) => making.cancel(why);
    outgoing._stampAsked(cost, 'node');
    const stamping = outgoing.stamping;
    making.started.then((at) => outgoing._stampStarted(stamping, at), () => {});
    try {
      const stamp = await making.done;
      outgoing._stampMade();
      return stamp;
    } finally {
      outgoing._stopStamp = null;
    }
  }

  // ---- receiving (§7) ------------------------------------------------------------

  _onOpportunistic(received) {
    // §7.1: the LXMF data is the address's own hash, then the plaintext.
    return this._inOrder('an opportunistic message', () =>
      this._receive(concat(this.address, received.plaintext), { method: 'opportunistic', prove: () => received.prove() }),
    );
  }

  _watchDeliveryLink(link) {
    link.on('data', (packet) => {
      this._inOrder('a message on a link', () => this._receive(packet.data, { method: 'direct', prove: () => packet.prove() }));
    });
    link.on('resource', (transfer) => {
      // A Resource is proved when complete, before the filter sees it (§7.4).
      this._track(
        transfer.done.then(
          (data) => this._inOrder('a message Resource', () => this._receive(data, { method: 'direct', prove: null })),
          () => {},
        ),
      );
    });
  }

  /**
   * A message the RFed node pushed over its link (RFed's standard, §7.5): an
   * LXMF data, taken as a fetched message. Gives what became of it: 'held
   * already', or one of `_receive`'s outcomes. Its transient id is noted as
   * held, so the next `/get` purges it unread, unless the web client could
   * not take it in ('unreadable', 'not ours'): then it waits at the node,
   * and the next `/get` downloads it and purges it unread.
   */
  receivePropagated(data) {
    return this._inOrder('a pushed message', async () => {
      const transientId = toHex(await transientIdOf(data));
      if (this.held.has(transientId)) return 'held already';
      const packed = await openLxmfData(data, this.address, this.identity, this.delivery.ratchetKeys);
      const outcome = packed ? await this._receive(packed, { method: 'propagated', prove: null, transientId }) : 'unreadable';
      if (HOLDS.has(outcome)) await this.held.add(transientId);
      return outcome;
    });
  }

  /**
   * The web client's answer to a push (§7.5): `data` is the request's data on
   * the RFed link. `[true]` when the web client holds the message (kept, held
   * already, dropped by the filter, refused whole, or refused before its
   * proof); `[false, "failed"]` when it cannot take it in (too short, not for
   * its own address nor its Distro's, impossible to decrypt, or not a
   * message);
   * `[false, "invalid"]` when the data is not a bin of more than 16 bytes. A
   * push for the Distro goes to `distro.handle(data)`, RFed's Distro handling,
   * whose answer is sent as it is; when it gives none, `[false, "failed"]`
   * goes, so the RFed node always hears back.
   */
  async answerPush(data, { distro = null } = {}) {
    if (!(data instanceof Uint8Array) || data.length <= ADDRESS_LENGTH) return [false, 'invalid'];
    const to = data.subarray(0, ADDRESS_LENGTH);
    try {
      if (equal(to, this.address)) return HOLDS.has(await this.receivePropagated(data)) ? [true] : [false, 'failed'];
      if (distro && equal(to, distro.hash)) {
        const answer = await distro.handle(data);
        return answer === undefined ? [false, 'failed'] : answer;
      }
    } catch (error) {
      this.log('warn', `a pushed message could not be taken: ${error.message}`, { to: toHex(to) });
      return [false, 'failed'];
    }
    return [false, 'failed'];
  }

  /**
   * Answers the RFed node's pushes on `link`, the web client's RFed link:
   * requests to `/lxmf/delivery` (§7.5). `distro` (`{ hash, handle(data) }`)
   * is the web client's Distro, when it has one.
   */
  servePushes(link, { distro = null } = {}) {
    return link.handle(PUSH_PATH, (request) => this.answerPush(request.data, { distro }));
  }

  // §7.4, Our rule: the privacy filter first, then read, then the
  // application's word, then the proof, the ticket, the seen hashes. Gives
  // what became of the message: 'kept' (shown), 'notification', 'seen' (a
  // copy of one kept before), 'filtered', 'refused' (by the application),
  // 'refused whole' (§2), 'unreadable' (not a message), or 'not ours' (for
  // another address: dropped before anything else, unproved, §7.2).
  async _receive(packed, { method, prove, transientId = null }) {
    if (!(packed instanceof Uint8Array) || packed.length <= HEADER_LENGTH) return 'unreadable';
    if (!equal(packed.subarray(0, ADDRESS_LENGTH), this.address)) return 'not ours';
    const source = sourceOf(packed);
    const kept = await this.filter({ source, sourceHex: toHex(source), method, peekFields: () => peekFields(packed) });
    if (!kept) return 'filtered'; // dropped on the spot: not read, not proved, nothing stored
    let message = null;
    let refusedWhole = false;
    try {
      message = await readMessage(packed);
    } catch (error) {
      if (!(error instanceof PayloadRefused)) throw error;
      this.log('info', `a message was refused whole: ${error.message}`, { source: toHex(source) });
      refusedWhole = true;
    }
    if (!message) {
      if (kept === 'source' && prove) await prove(); // still proved when kept for its source
      return refusedWhole ? 'refused whole' : 'unreadable';
    }
    const known = this.endpoint.known(message.sourceHash);
    const validity = await validityOf(message, known ? known.identity : null);
    if (!(await this.accept({ message, validity, method, kept }))) return 'refused';
    if (prove) await prove();
    if (validity === Validity.VALIDATED) await this._rememberTicket(message);
    if (this.seen.has(message.hashHex)) return 'seen';
    await this.seen.add(message.hashHex);
    if (isDeliveryNotification(message)) {
      const ticket = notificationTicketOf(message.fields);
      const sends = [...(this._waiting.get(ticket) ?? [])];
      this._waiting.delete(ticket);
      for (const outgoing of sends) outgoing._deliveredBy('notification');
      this.emit('notification', { message, outgoing: sends.at(-1) ?? null });
      return 'notification'; // never shown or stored as a message
    }
    this.emit('message', { message, validity, method, transientId });
    return 'kept';
  }

  // §8.2: one per source, the newest, until it expires.
  async _rememberTicket(message) {
    const ticket = lxmfTicketOf(message.fields);
    if (!ticket || ticket.expires <= this.endpoint.clock.now()) return;
    this.tickets[message.sourceHashHex] = { expires: ticket.expires, ticket: toHex(ticket.ticket) };
    for (const [source, t] of Object.entries(this.tickets)) if (t.expires <= this.endpoint.clock.now()) delete this.tickets[source];
    await this.store.set('lxmf.tickets', this.tickets);
  }

  /** The ticket remembered for a source (bytes or hex): `{ expires, ticket }`, or null. */
  ticketFor(sourceHash) {
    const t = this.tickets[hexOf(sourceHash)];
    return t && t.expires > this.endpoint.clock.now() ? { expires: t.expires, ticket: fromHex(t.ticket) } : null;
  }

  // ---- fetching from the node: /get (§7.5) -------------------------------------

  /**
   * Our rules (§7.5): the list, then one message at a time; one already held
   * is not downloaded again; every message the node returned, and every listed
   * one already held, is purged in one request at the end. Gives `{ listed,
   * downloaded, purged }`.
   */
  fetch() {
    if (this._fetching) return this._fetching;
    this._fetching = this._track(
      this._fetch().finally(() => {
        this._fetching = null;
      }),
    );
    return this._fetching;
  }

  async _fetch() {
    const link = await this._linkToNode();
    const ask = async (data) => {
      const answer = readGetAnswer((await link.request(GET_PATH, data).response).data);
      if (answer.error !== undefined) throw new ReticulumError('refused', `the propagation node answered /get with ${typeof answer.error === 'number' ? `0x${answer.error.toString(16)}` : answer.error}`);
      return answer.items;
    };
    const listed = await ask(listRequest());
    const purge = [];
    let downloaded = 0;
    for (const id of listed) {
      if (this.held.has(toHex(id))) {
        purge.push(id);
        continue;
      }
      const items = await ask(getOneRequest(id));
      for (const data of items) {
        const transientId = await transientIdOf(data);
        purge.push(transientId);
        if (this.held.has(toHex(transientId))) continue; // pushed meanwhile: purged unread
        await this.held.add(toHex(transientId));
        downloaded++;
        const packed = await openLxmfData(data, this.address, this.identity, this.delivery.ratchetKeys);
        if (packed) await this._inOrder('a fetched message', () => this._receive(packed, { method: 'propagated', prove: null, transientId: toHex(transientId) }));
      }
    }
    if (purge.length) await ask(purgeRequest(purge));
    return { listed: listed.length, downloaded, purged: purge.length };
  }
}

// The fields of a payload, read just far enough for the filter (§7.4), or
// null: keyed as readMessage keys them (keyedAsPhones), so the filter's look
// sees no field the message itself does not have.
function peekFields(packed) {
  try {
    const payload = packed.subarray(HEADER_LENGTH);
    const { value } = msgpack.decodeAt(payload, 0, { maxDepth: MAX_NESTING }); // bytes after it are not read (§5.4)
    return Array.isArray(value) && value[3] instanceof Map ? keyedAsPhones(payload, value[3]) : null;
  } catch {
    return null;
  }
}

