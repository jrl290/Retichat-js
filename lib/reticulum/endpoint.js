// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The Endpoint: the browser's Reticulum stack behind one interface, its PHP
// node (RETICULUM_BEHAVIOUR.md §1). It keeps the table of one's own
// destinations (§4.2), what announces taught it (§6.3), the links (§8) and
// the records of packets sent to single destinations (§7). It is never a
// transport node.
//
// Everything that changes state runs one step at a time, in the order it
// arrived: received packets, calls from the
// application, and timers. So packets reach the interface in the order the
// application sent them, even though WebCrypto is asynchronous. A path
// request, or a link request whose key is searched for, joins that queue once
// its search has ended (§13.3, §13.4).

import { buildAnnounce, readAnnounce } from './announce.js';
import { concat, equal, toHex } from './bytes.js';
import { systemClock } from './clock.js';
import { systemRandom } from './crypto.js';
import { Emitter } from './emitter.js';
import { ReticulumError } from './errors.js';
import { Identity, ratchetIdOf } from './identity.js';
import { Link, UNKNOWN_HOPS } from './link.js';
import { PATH_REQUEST_NAME, destinationHashOf, destinationName, nameHashOf } from './names.js';
import {
  Context,
  DestinationType,
  MAX_HOPS,
  MAX_SINGLE_PLAINTEXT,
  MTU,
  PacketType,
  decodePacket,
  encodePacket,
  packetHash,
} from './packet.js';
import { OwnRatchets, REMEMBERED_RATCHET_SECONDS } from './ratchets.js';
import { pathHashOf } from './requests.js';
import { ANNOUNCE_STAMP_COST, ANNOUNCE_STAMP_LENGTH, announceStampMaterial, fixedPointOf, isWorth, searchAnnounceStamp, searchPathRequestStamp } from './stamps.js';
import { ActionWatch } from './watch.js';

export { UNKNOWN_HOPS };

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

/** A logger that writes to the console at `level` and above. */
export function consoleLog(level = 'info') {
  const min = LEVELS[level] ?? 20;
  return (lvl, message, details = {}) => {
    if ((LEVELS[lvl] ?? 20) < min) return;
    const line = `[reticulum] ${message}`;
    if (lvl === 'error') console.error(line, details);
    else if (lvl === 'warn') console.warn(line, details);
    else console.log(line, details);
  };
}

/** What the browser remembers of someone else's destination, from its announce (§6.3) or the application. */
export class KnownDestination {
  constructor(hash, identity, nameHash) {
    this.hash = hash;
    this.hashHex = toHex(hash);
    this.identity = identity;
    this.nameHash = nameHash;
    this.appData = null;
    /** The hop count of the announce that brought the key, or null when not known. */
    this.hops = null;
    /** The newest ratchet announced: `{ publicKey, receivedAt }`, or null. */
    this.ratchet = null;
    /**
     * The link cost in bits its last announce named, when that announce's
     * stamp was worth 23.5 (§13.2), or null. Above 0, a link request to it
     * carries a key worth the cost (§13.3).
     */
    this.linkCost = null;
    this.lastAnnounceAt = null;
  }

  /** The ratchet to encrypt to now: the newest one announced, while it is younger than 30 days (§3.2, §11). */
  currentRatchet(now) {
    if (!this.ratchet) return null;
    return now - this.ratchet.receivedAt < REMEMBERED_RATCHET_SECONDS ? this.ratchet.publicKey : null;
  }

  /** What the application may keep for its contacts; give it back to `Endpoint.remember()`. */
  export() {
    return {
      destinationHash: this.hash,
      publicKey: this.identity.publicKey,
      nameHash: this.nameHash,
      appData: this.appData,
      ratchet: this.ratchet ? this.ratchet.publicKey : null,
      ratchetReceivedAt: this.ratchet ? this.ratchet.receivedAt : null,
      linkCost: this.linkCost,
    };
  }
}

/** A packet sent to someone else's single destination, waiting for its proof (§7.1, §7.4). */
export class SentPacket extends Emitter {
  constructor(endpoint, destination, raw) {
    super();
    this.endpoint = endpoint;
    this.destination = destination;
    this.raw = raw;
    this.hash = null; // full packet hash, set once sent
    this.truncatedHash = null;
    this.state = 'sending'; // sending, sent, proved, lost, forgotten
    this.watch = null;
    this.proved = new Promise((resolve, reject) => {
      this._resolve = resolve;
      this._reject = reject;
    });
    this.proved.catch(() => {});
  }

  /** Stops waiting for the proof. How long to wait is the application's choice (§7.4). */
  forget() {
    if (this.state === 'proved' || this.state === 'forgotten') return;
    this.state = 'forgotten';
    this.endpoint._sent.delete(toHex(this.truncatedHash || new Uint8Array(0)));
    this.endpoint._forgetOutbound(this.hash);
    if (this.watch) this.watch.cancel();
    this._reject(new ReticulumError('cancelled', 'no longer waiting for the proof'));
  }

  // §7.4: 64 bytes, a valid signature of the full hash by the recipient's
  // identity; or 96 bytes, the full hash then that signature.
  async _proof(packet) {
    if (this.state !== 'sent' && this.state !== 'lost') return false;
    const data = packet.data;
    let signature;
    if (data.length === 64) signature = data;
    else if (data.length === 96 && equal(data.subarray(0, 32), this.hash)) signature = data.subarray(32);
    else return false;
    if (!(await this.destination.identity.verify(this.hash, signature))) return false;
    this.state = 'proved';
    this.endpoint._sent.delete(toHex(this.truncatedHash));
    this.endpoint._forgetOutbound(this.hash);
    if (this.watch) this.watch.succeeded();
    this.emit('proved', this);
    this._resolve(this);
    return true;
  }

  _lost(report) {
    if (this.state !== 'sent') return;
    this.state = 'lost';
    if (!report.abandoned && this.watch) this.watch.cancel(); // the failure is said by 'lost'
    this.emit('lost', report);
  }
}

/** A packet received by one's own single destination (§7.2). */
export class ReceivedPacket {
  constructor(destination, packet, plaintext, ratchetId, hash) {
    this.destination = destination;
    this.plaintext = plaintext;
    this.hops = packet.hops;
    /** The full packet hash. */
    this.hash = hash;
    /** The ratchet id that opened it, or null when the identity key did. */
    this.ratchetId = ratchetId;
    this.raw = packet.raw;
  }

  /** Sends the proof that this destination received the packet (§7.3). */
  prove() {
    return this.destination._prove(this.hash);
  }
}

/** One of the browser's own single destinations (§4). */
export class OwnDestination extends Emitter {
  constructor(endpoint, identity, name, nameHash, hash, options) {
    super();
    this.endpoint = endpoint;
    this.identity = identity;
    this.name = name;
    this.nameHash = nameHash;
    this.hash = hash;
    this.hashHex = toHex(hash);
    this.acceptsLinks = !!options.acceptLinks;
    this.enforceRatchets = !!options.enforceRatchets;
    /** What this destination takes of ordinary Resources on links it accepts: 'none', 'all', or a judge function (§10.9). */
    this.resources = options.resources ?? 'none';
    /** The largest packed request it takes (§9.1); Infinity for no limit. */
    this.maxRequestSize = options.maxRequestSize ?? Infinity;
    /** Proves every ordinary data packet on links it accepts (§8.5). */
    this.proveLinkPackets = !!options.proveLinkPackets;
    this.ratchets = null;
    /** Its announce stamp (§13.2), 14 bytes, or null: once set, every announce carries it. */
    this.stamp = null;
    /** The second its last announce carries (§6.2); 0 before the first. */
    this.emittedAt = 0;
    /** Request handlers by path hash (hex), for links this destination accepts. */
    this.handlers = new Map();
    this.removed = false;
  }

  /** What its announce stamp is made over (§13.2): its hash, public key and name hash, 90 bytes. */
  get stampMaterial() {
    return announceStampMaterial(this.hash, this.identity.publicKey, this.nameHash);
  }

  /**
   * Gives this destination the announce stamp kept for it (§13.2, §11), so
   * that every announce from now on carries it. A stamp that is not worth 25
   * over the destination's material is refused (ReticulumError 'invalid'),
   * and makeStamp() makes a new one.
   */
  useStamp(stamp) {
    if (!(stamp instanceof Uint8Array) || stamp.length !== ANNOUNCE_STAMP_LENGTH || !isWorth(this.stampMaterial, stamp, ANNOUNCE_STAMP_COST)) {
      throw new ReticulumError('invalid', `the stamp is not worth ${ANNOUNCE_STAMP_COST} over this destination's material`);
    }
    this.stamp = stamp.slice();
  }

  /**
   * Searches for this destination's announce stamp, worth 25 (§13.2), on
   * this thread in slices of about 30 ms that let the event loop run. Then
   * the destination uses it, as after useStamp(), and it is given back for
   * the application to keep with the identity. `onProgress({ tries,
   * expected })` is called after each slice, `expected` being the average
   * number of tries (2^25); aborting `signal` stops the search with
   * ReticulumError 'cancelled'.
   */
  async makeStamp({ signal = null, onProgress = null } = {}) {
    const { stamp } = await searchAnnounceStamp(this.stampMaterial, { signal, onProgress, random: this.endpoint.random });
    this.stamp = stamp;
    return stamp.slice();
  }

  /** The ratchet key pairs this destination decrypts with, newest first (none without ratchets). */
  get ratchetKeys() {
    return this.ratchets && this.ratchets.enabled ? this.ratchets.keys : [];
  }

  /**
   * Announces this destination (§6.2): rotates its ratchets when due
   * (§4.3), signs, and sends. `appData` is bytes or null. Gives the bytes
   * sent. What the interface reports of them later (§5.7) is the caller's to
   * hear: `onCarried({ hash })` when its node has taken the announce,
   * `onLost({ hash, abandoned, unsent })` when it will never leave.
   */
  announce(appData = null, { onLost = null, onCarried = null } = {}) {
    return this.endpoint.run(() => this._announce(appData, Context.NONE, { onLost, onCarried }));
  }

  async _announce(appData, context, { onLost, onCarried }) {
    if (this.removed) throw new ReticulumError('closed', 'this destination was removed');
    const ep = this.endpoint;
    const now = ep.clock.now();
    let ratchet = null;
    if (this.ratchets && this.ratchets.enabled) {
      await this.ratchets.rotateIfDue(now, ep.random);
      const newest = this.ratchets.newest();
      if (newest) {
        ratchet = newest.publicKey;
        ep._rememberOwnRatchet(this, ratchet, now);
      }
    }
    this.emittedAt = Math.max(Math.floor(now), this.emittedAt + 1);
    const raw = await buildAnnounce({
      identity: this.identity,
      nameHash: this.nameHash,
      destinationHash: this.hash,
      ratchet,
      appData,
      stamp: this.stamp,
      random5: ep.random(5),
      emittedAt: this.emittedAt,
      context,
    });
    const tracker = (report) => onLost?.(report);
    tracker.onCarried = (report) => ep._background('telling that an announce was carried', () => onCarried?.(report));
    await ep._transmit(raw, tracker);
    return raw;
  }

  /**
   * Answers requests for `path` on links this destination accepts (§9).
   * `handler(request)` gives the response's data (any msgpack value; null
   * sends nil), or undefined to send nothing. `allow(remoteIdentity, link)`,
   * when given, must say true for the request to be handled.
   */
  async handle(path, handler, { allow = null } = {}) {
    const key = toHex(await pathHashOf(path));
    if (handler === null) this.handlers.delete(key);
    else this.handlers.set(key, { path, handler, allow });
  }

  /** Takes this destination out of the table; links already up stay up. */
  remove() {
    this.removed = true;
    this.endpoint._own.delete(this.hashHex);
  }

  async _receiveData(packet) {
    const ep = this.endpoint;
    const opened = await this.identity.decrypt(packet.data, { ratchets: this.ratchetKeys, enforceRatchets: this.enforceRatchets });
    if (!opened) {
      ep.log('debug', 'a packet to one of our destinations could not be decrypted; dropped', { destination: this.hashHex });
      return;
    }
    const hash = await packetHash(packet.raw);
    let ratchetId = null;
    if (opened.ratchet) ratchetId = await ratchetIdOf(opened.ratchet.publicKey);
    this.emit('packet', new ReceivedPacket(this, packet, opened.plaintext, ratchetId, hash));
  }

  // §7.3: flags 03, to the truncated hash of the packet proved, the short form.
  _prove(fullHash) {
    return this.endpoint.run(async () => {
      const signature = await this.identity.sign(fullHash);
      const raw = encodePacket({
        packetType: PacketType.PROOF,
        destinationType: DestinationType.SINGLE,
        destination: fullHash.subarray(0, 16),
        context: Context.NONE,
        data: signature,
      });
      await this.endpoint._transmit(raw);
      return raw;
    });
  }
}

/**
 * The browser's Reticulum endpoint.
 *
 * Options: `clock` ({ now(), after(seconds, fn) }), `random` ((n) =>
 * Uint8Array), `log` ((level, message, details) => void), `decompress`
 * (null: compressed Resources are refused, as today's web client does;
 * otherwise `async (bytes, limit) => Uint8Array`, §10.10).
 */
export class Endpoint extends Emitter {
  constructor({ clock = systemClock, random = systemRandom, log = consoleLog(), decompress = null } = {}) {
    super();
    this.clock = clock;
    this.random = random;
    this.log = log;
    this.decompress = decompress;
    this.interface = null;
    this._tail = Promise.resolve();
    this._own = new Map();
    this._known = new Map();
    this._links = new Map();
    this._sent = new Map();
    this._outbound = new Map();
    /** Every packet received, counted: what a request's wait says arrived elsewhere (requests.js). */
    this.received = 0;
    this._pathWatches = new Map();
    this._pathRequestHash = null;
    /** What its path requests give as the sender's transport id (§6.4). */
    this.transportId = random(16);
    this._pathRequests = Promise.resolve(); // settles once those asked for so far have gone or failed
    this._stopping = new AbortController();
    /**
     * §2.7: whether the connection is fast, from the round trip of the link to
     * the RFed node, which the application reports (setConnectionRoundTrip).
     * Until then it counts as slow, and the 5-second watches log nothing.
     */
    this.fastConnection = false;
    this.connectionRoundTrip = null;
  }

  /**
   * §2.7: the round trip (seconds) the link to the RFed node measured, each
   * time that link comes up. 1 second or less is a fast connection, on which
   * the 5-second watches log; more is a slow one, on which they do not.
   */
  setConnectionRoundTrip(seconds) {
    this.connectionRoundTrip = seconds;
    this.fastConnection = Number.isFinite(seconds) && seconds <= 1;
  }

  onListenerError(name, error) {
    this.log('error', `a listener for "${name}" threw`, { error: String(error && error.stack ? error.stack : error) });
  }

  // ---- ordering -----------------------------------------------------------

  /** Runs `fn` after everything queued before it; gives its result. */
  run(fn) {
    const result = this._tail.then(() => fn());
    this._tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /** Runs `fn` in order, reporting a failure to the log instead of the caller. */
  _background(what, fn) {
    this.run(fn).catch((error) => this.log('error', `${what} failed`, { error: String(error && error.stack ? error.stack : error) }));
  }

  /** Calls `fn` (in order) `seconds` from now; gives `{ cancel() }`. */
  _after(seconds, what, fn) {
    let cancelled = false;
    const timer = this.clock.after(seconds, () => {
      if (!cancelled) this._background(what, () => (cancelled ? undefined : fn()));
    });
    return {
      cancel() {
        cancelled = true;
        timer.cancel();
      },
    };
  }

  /** Resolves once nothing is queued and no path request waits for its stamp. */
  async idle() {
    for (;;) {
      const tail = this._tail;
      const asked = this._pathRequests;
      await asked;
      await tail;
      if (tail === this._tail && asked === this._pathRequests) return;
    }
  }

  // ---- the interface ------------------------------------------------------

  /**
   * Attaches the one interface (the PostInterface of `spec/`). It must have
   * `send(raw, hashHex)`, which takes a packet into its queue in the order
   * given or throws when it cannot, and `connect(sink)`, after which it
   * calls `sink.receive(raw)` for each packet it receives,
   * `sink.lost({ hashes, abandoned, unsent })` for packets it had accepted
   * that will never leave (full packet hashes, hex; §5.7), and
   * `sink.carried(hashes)` for packets its node has taken.
   */
  attach(iface) {
    this.interface = iface;
    iface.connect({
      receive: (raw) => this.receive(raw),
      lost: (report) => this.lost(report),
      carried: (hashes) => this.carried(hashes),
    });
  }

  /**
   * The interface's report that its node took these packets (full hashes,
   * hex): they can no longer be reported lost, so nothing waits for that.
   */
  carried(hashes) {
    for (const hex of hashes || []) {
      const tracker = this._outbound.get(hex);
      this._outbound.delete(hex);
      // A request hears that its packet was taken (PendingRequest._carried), and who announced, that the announce was.
      tracker?.onCarried?.({ hash: hex });
    }
  }

  /** Hands the stack one received packet. */
  receive(raw) {
    this._background('receiving a packet', () => this._receive(raw));
  }

  /** The interface's report that packets it accepted will never leave (§5.7). */
  lost(report) {
    this._background('handling a lost report', () => {
      const abandoned = !!report.abandoned;
      for (const hex of report.hashes || []) {
        const tracker = this._outbound.get(hex);
        if (!tracker) continue;
        this._outbound.delete(hex);
        tracker({ hash: hex, abandoned, unsent: (report.unsent || []).includes(hex) });
      }
    });
  }

  /**
   * Gives one packet to the interface. `onLost(report)`, when given, is
   * called if the interface reports it lost. Gives the full packet hash.
   */
  async _transmit(raw, onLost = null) {
    if (raw.length > MTU) throw new ReticulumError('too-long', `a packet of ${raw.length} bytes is longer than ${MTU}`);
    if (!this.interface) throw new ReticulumError('no-interface', 'no interface is attached');
    const hash = await packetHash(raw);
    const hex = toHex(hash);
    if (onLost) this._outbound.set(hex, onLost);
    try {
      this.interface.send(raw, hex);
    } catch (error) {
      this._outbound.delete(hex);
      throw error instanceof ReticulumError ? error : new ReticulumError('no-interface', `the interface refused the packet: ${error.message || error}`);
    }
    return hash;
  }

  _forgetOutbound(hash) {
    if (hash) this._outbound.delete(toHex(hash));
  }

  // ---- own destinations ---------------------------------------------------

  /**
   * Adds one of the browser's own single destinations (§4.2), named by an
   * app name and aspects ('lxmf.delivery' or ['lxmf', 'delivery']).
   * Options: `ratchets` (the store of §4.3: { load(), save(bytes) }; none
   * when not given), `enforceRatchets`, `acceptLinks`, `resources`,
   * `maxRequestSize`, `proveLinkPackets`.
   */
  async addDestination(identity, name, options = {}) {
    if (!identity.canSign) throw new TypeError('an own destination needs an identity with its private key');
    const fullName = destinationName(name);
    const nameHash = await nameHashOf(fullName);
    const hash = await destinationHashOf(nameHash, identity.hash);
    const dest = new OwnDestination(this, identity, fullName, nameHash, hash, options);
    if (options.ratchets) {
      dest.ratchets = new OwnRatchets(identity, options.ratchets, this.log);
      await dest.ratchets.load();
    }
    return this.run(() => {
      if (this._own.has(dest.hashHex)) throw new ReticulumError('invalid', `destination ${dest.hashHex} is already one of ours`);
      this._own.set(dest.hashHex, dest);
      return dest;
    });
  }

  /** One of our own destinations by hash, or null. */
  ownDestination(hash) {
    return this._own.get(typeof hash === 'string' ? hash : toHex(hash)) || null;
  }

  // ---- what announces taught us -------------------------------------------

  /** What is known of someone else's destination, or null. */
  known(hash) {
    return this._known.get(typeof hash === 'string' ? hash : toHex(hash)) || null;
  }

  /**
   * Remembers a destination the application keeps (its contacts, §11).
   * Takes `{ publicKey, nameHash or name, appData, hops, ratchet,
   * ratchetReceivedAt, linkCost }`; checks that they make `destinationHash`
   * when it is given. A different key for a known address is refused (§6.3).
   */
  async remember({ destinationHash = null, publicKey, nameHash = null, name = null, appData = null, hops = null, ratchet = null, ratchetReceivedAt = null, linkCost = null }) {
    if (linkCost !== null) fixedPointOf(linkCost); // throws for anything but a number of bits
    const identity = await Identity.fromPublicKey(publicKey);
    const nh = nameHash || (await nameHashOf(name));
    const hash = await destinationHashOf(nh, identity.hash);
    if (destinationHash && !equal(destinationHash, hash)) throw new ReticulumError('invalid', 'the key and name do not make that destination hash');
    return this.run(() => {
      const hex = toHex(hash);
      let known = this._known.get(hex);
      if (known && !known.identity.sameAs(identity)) throw new ReticulumError('invalid', `a different key is already known for ${hex}`);
      if (!known) {
        known = new KnownDestination(hash, identity, nh);
        this._known.set(hex, known);
      }
      if (appData !== null) known.appData = appData;
      if (hops !== null) known.hops = hops;
      if (linkCost !== null) known.linkCost = linkCost;
      if (ratchet && (!known.ratchet || (ratchetReceivedAt ?? 0) >= known.ratchet.receivedAt)) {
        known.ratchet = { publicKey: ratchet.slice(), receivedAt: ratchetReceivedAt ?? this.clock.now() };
      }
      return known;
    });
  }

  /** Forgets a destination; links to it already up stay up. */
  forget(hash) {
    this._known.delete(typeof hash === 'string' ? hash : toHex(hash));
  }

  // §4.3: an own destination remembers the ratchet it announces as the
  // newest known for its own hash, as it would for anyone else's.
  _rememberOwnRatchet(dest, ratchet, now) {
    let known = this._known.get(dest.hashHex);
    if (!known) {
      known = new KnownDestination(dest.hash, dest.identity.publicOnly(), dest.nameHash);
      this._known.set(dest.hashHex, known);
    }
    known.ratchet = { publicKey: ratchet, receivedAt: now };
  }

  async _receiveAnnounce(packet) {
    if (packet.destinationType !== DestinationType.SINGLE) {
      this.log('debug', 'an announce not to a single destination; dropped', {});
      return;
    }
    const hex = toHex(packet.destination);
    if (this._own.has(hex)) return; // §5.6: our own announce, heard back
    const read = await readAnnounce(packet);
    if (!read.ok) {
      this.log('debug', `an announce was refused: ${read.reason}`, { destination: hex });
      return;
    }
    let known = this._known.get(hex);
    if (known && !known.identity.sameAs(read.identity)) {
      this.log('warn', 'an announce with a different key for a known address was refused', { destination: hex });
      return;
    }
    const now = this.clock.now();
    if (!known) {
      known = new KnownDestination(read.destinationHash, read.identity, read.nameHash);
      this._known.set(hex, known);
    }
    known.appData = read.appData;
    known.linkCost = read.linkCost;
    known.hops = packet.hops;
    known.lastAnnounceAt = now;
    if (read.ratchet) known.ratchet = { publicKey: read.ratchet, receivedAt: now };
    const watch = this._pathWatches.get(hex);
    if (watch) {
      this._pathWatches.delete(hex);
      watch.succeeded();
    }
    this.emit('announce', {
      destinationHash: read.destinationHash,
      identity: read.identity,
      publicKey: read.publicKey,
      nameHash: read.nameHash,
      appData: read.appData,
      linkCost: read.linkCost,
      hops: packet.hops,
      ratchet: read.ratchet,
      emittedAt: read.emittedAt,
      pathResponse: read.pathResponse,
      known,
    });
  }

  // ---- sending to single destinations -------------------------------------

  /**
   * Sends `plaintext` (at most 399 bytes) to someone else's single
   * destination, encrypted to its newest remembered ratchet or its identity
   * (§7.1). Gives a SentPacket, whose `proved` settles when its proof comes.
   */
  send(destinationHash, plaintext) {
    return this.run(async () => {
      const known = this.known(destinationHash);
      if (!known) throw new ReticulumError('unknown-destination', 'no public key is known for this destination; ask for its path first');
      if (plaintext.length > MAX_SINGLE_PLAINTEXT) {
        throw new ReticulumError('too-long', `${plaintext.length} bytes is more than one packet carries (${MAX_SINGLE_PLAINTEXT})`);
      }
      const data = await known.identity.encrypt(plaintext, { ratchet: known.currentRatchet(this.clock.now()), random: this.random });
      const raw = encodePacket({
        packetType: PacketType.DATA,
        destinationType: DestinationType.SINGLE,
        destination: known.hash,
        context: Context.NONE,
        data,
      });
      const sent = new SentPacket(this, known, raw);
      const hash = await this._transmit(raw, (report) => sent._lost(report));
      sent.hash = hash;
      sent.truncatedHash = hash.slice(0, 16);
      sent.state = 'sent';
      // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
      sent.watch = new ActionWatch(this, 'a packet being proved', { destination: known.hashHex });
      this._sent.set(toHex(sent.truncatedHash), sent);
      return sent;
    });
  }

  // ---- path requests ------------------------------------------------------

  /** The hash of `rnstransport.path.request` (§6.4). */
  async pathRequestHash() {
    if (!this._pathRequestHash) this._pathRequestHash = await destinationHashOf(await nameHashOf(PATH_REQUEST_NAME));
    return this._pathRequestHash;
  }

  /**
   * Asks the network for a destination's announce (§6.4). The answer, if any
   * node has one, arrives as an announce. The request's stamp (§13.4) is
   * searched for first, outside the endpoint's queue, so other packets go out
   * meanwhile. Requests are stamped and sent one at a time, in the order
   * asked. Gives the bytes sent.
   */
  requestPath(destinationHash) {
    const request = this._pathRequests.then(() => this._requestPath(destinationHash));
    this._pathRequests = request.catch(() => {});
    return request;
  }

  /**
   * Ends the endpoint's path requests for good: one that waits for its stamp,
   * or is asked for later, is not sent and fails with 'cancelled' (§13.4).
   */
  stop() {
    this._stopping.abort();
  }

  async _requestPath(destinationHash) {
    const { signal } = this._stopping;
    const tag = this.random(16);
    const { stamp } = await searchPathRequestStamp(destinationHash, tag, { signal, random: this.random });
    return this.run(async () => {
      if (signal.aborted) throw new ReticulumError('cancelled', 'the endpoint was stopped');
      const raw = encodePacket({
        packetType: PacketType.DATA,
        destinationType: DestinationType.PLAIN,
        destination: await this.pathRequestHash(),
        context: Context.NONE,
        data: concat(destinationHash, this.transportId, tag, Uint8Array.of(0xc1, 0x00), stamp),
      });
      await this._transmit(raw);
      const hex = toHex(destinationHash);
      // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
      if (!this._pathWatches.has(hex)) this._pathWatches.set(hex, new ActionWatch(this, 'a path request being answered', { destination: hex }));
      return raw;
    });
  }

  // ---- links --------------------------------------------------------------

  /**
   * Opens a link to someone else's single destination (§8.1). Gives the
   * Link at once; its `established` promise and its 'up' and 'closed'
   * events give the outcome. Options: `resources`,
   * `maxRequestSize`, `proveLinkPackets` (as for own destinations, for this
   * end of the link). When the destination named a link cost, the request's
   * key is searched for first, for up to 15 s (§13.3).
   */
  openLink(destinationHash, options = {}) {
    const known = this.known(destinationHash);
    if (!known) throw new ReticulumError('unknown-destination', 'no public key is known for this destination; ask for its path first');
    const link = Link.initiate(this, known, options);
    link._open();
    return link;
  }

  /** The link with this id, or null. */
  link(id) {
    return this._links.get(typeof id === 'string' ? id : toHex(id)) || null;
  }

  /** Every link this endpoint holds now, opened here or accepted (§8). */
  links() {
    return [...this._links.values()];
  }

  // ---- receiving (§5.6) ---------------------------------------------------

  async _receive(raw) {
    this.received++;
    const packet = decodePacket(raw);
    if (!packet) return this.log('debug', 'a packet too short for its header was dropped', {});
    if (packet.hasAccessCode) return this.log('debug', 'a packet with an interface access code was dropped', {});
    if (packet.hops >= MAX_HOPS) return this.log('debug', 'a packet with too many hops was dropped', {});
    packet.hops += 1;
    const hex = toHex(packet.destination);
    switch (packet.packetType) {
      case PacketType.ANNOUNCE:
        return this._receiveAnnounce(packet);
      case PacketType.LINK_REQUEST: {
        const dest = this._own.get(hex);
        if (dest && packet.destinationType === DestinationType.SINGLE && dest.acceptsLinks) return Link.accept(this, dest, packet);
        return;
      }
      case PacketType.DATA: {
        if (packet.destinationType === DestinationType.LINK) {
          const link = this._links.get(hex);
          if (link) return link._receive(packet);
          return;
        }
        const dest = this._own.get(hex);
        if (dest && packet.destinationType === DestinationType.SINGLE) return dest._receiveData(packet);
        return;
      }
      case PacketType.PROOF: {
        if (packet.context === Context.LINK_REQUEST_PROOF) {
          const link = this._links.get(hex);
          if (link) return link._receiveLinkProof(packet);
          return;
        }
        if (packet.context === Context.RESOURCE_PROOF) {
          const link = this._links.get(hex);
          if (link) return link._receiveResourceProof(packet);
          return;
        }
        const link = this._links.get(hex);
        if (link) return link._receiveProof(packet);
        const sent = this._sent.get(hex);
        if (sent) return sent._proof(packet);
        return;
      }
      default:
        return;
    }
  }
}
