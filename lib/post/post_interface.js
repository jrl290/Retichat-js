// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The browser's PostInterface: its one interface, which carries whole
// Reticulum packets to and from its PHP node over HTTP POST, as
// spec/POST.md says (§3 challenge, §4 register, §5 exchange, §7 goodbye,
// §8 and §9 a lost or superseded session, §14 the client's rules). It is
// the interface an Endpoint attaches (reticulum/endpoint.js).
//
// This is the web client's earlier post_interface.js (our own code) moved
// onto this library's types: the same protocol and rules, in the order the
// spec gives them.

import { toHex } from '../reticulum/bytes.js';
import { systemClock } from '../reticulum/clock.js';
import { Emitter } from '../reticulum/emitter.js';
import { consoleLog } from '../reticulum/endpoint.js';
import { ReticulumError } from '../reticulum/errors.js';
import { decryptSessionToken, isLowerHex, signRegistration } from './registration.js';

/** An `error` code as spec §13 writes them; anything else in that field is never acted on. */
const ERROR_CODE = /^[a-z0-9_]{1,64}$/;

/** An answer after which the interface stops, saying `reason` (§14 "Stops"); `detail` is for the log. */
class Stop extends Error {
  constructor(reason, detail) {
    super(detail ?? reason);
    this.stopReason = reason;
  }
}

/** No protocol answer: a network failure, a 5xx, a 2xx that is not JSON, or, on an exchange, a 4xx §13 does not list. */
function failure(message, status = 0) {
  const error = new Error(message);
  error.status = status;
  return error;
}

const isRefusal = (status) => status >= 400 && status < 500;

function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function fromBase64(text) {
  try {
    const binary = atob(text);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/**
 * Options: `url` (the node's URL, such as https://retichat.com/reticulum),
 * `identity` (an Identity with its private key: it signs the registration
 * and decrypts the session token), `name`, `mode` (a Reticulum interface
 * mode that is not a transit mode, default 1), `clock`, `fetch`, `log`,
 * `page` (the window whose events it follows; none under Node) and `beacon`
 * (`navigator.sendBeacon` by default).
 *
 * Events: `registered`; `up` (the first 200 exchange after a registration or
 * a down); `down` (reason), once per run of failures; `stopped` (reason, a
 * sentence for a person), once, after which only a new interface asks the
 * node again; `lost` (`{ hashes, abandoned, unsent, reason }`, as reported
 * to the endpoint).
 */
export class PostInterface extends Emitter {
  static MAX_IMMEDIATE_EXCHANGES = 16;
  static BACKOFF_FIRST_SECONDS = 2;
  static BACKOFF_CAP_SECONDS = 300;
  static ANSWER_SECONDS = 5;
  static BITRATE = 1000000;
  static MTU = 500;
  /** The node's largest packet until its registration answer says (spec/POST.md §2): the MTU, plus the 16-byte transport id a transport node inserts. */
  static MAX_PACKET_BYTES = 516;

  static STOP_SUPERSEDED = 'This identity connected from another tab or device. Reload to connect here.';
  static STOP_STALE_CHALLENGE = 'Another registration of this identity got in first. Reload to connect here.';
  static STOP_DROPPED = 'The PHP node dropped this connection as soon as it was made. Reload to connect.';
  static STOP_BAD_ANSWER = "The PHP node's answer to this connection could not be verified. Reload to connect.";
  static STOP_REFUSED = 'The PHP node refused this connection. Reload to connect.';

  constructor({
    url,
    identity,
    name = 'Retichat Web',
    mode = 1,
    clock = systemClock,
    fetch: fetcher = typeof fetch === 'function' ? fetch.bind(globalThis) : null,
    log = consoleLog(),
    page = typeof window !== 'undefined' ? window : null,
    beacon = typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function' ? navigator.sendBeacon.bind(navigator) : null,
  }) {
    super();
    if (!identity || !identity.canSign) throw new TypeError('the PostInterface needs an identity with its private key');
    if ([3, 5, 6].includes(mode)) throw new TypeError('a browser never registers in a transit mode (spec §1)');
    this.url = String(url).replace(/\/$/, '');
    this.identity = identity;
    this.name = name;
    this.mode = mode;
    this.clock = clock;
    this.fetch = fetcher;
    this.log = log;
    this.page = page;
    this.beacon = beacon;
    this.sink = null;
    this.interfaceId = null;
    this.sessionToken = null;
    this.maxPacketBytes = PostInterface.MAX_PACKET_BYTES;
    this.maxBatchPackets = 64;
    this.idleSeconds = 1;
    this._queue = []; // { raw, hash }
    this._acks = []; // delivery batch ids owed
    this._timer = null;
    this._batchSeq = 0;
    this._running = false;
    this._inFlight = false;
    this._run = null;
    this._closing = null;
    this._closed = false;
    this._pending = false;
    this._up = null; // true after a 200 exchange, false after a failure, null before either and after each registration
    this._downReported = false;
    this._firstOfSession = false;
    this._sessionSigned = false;
    this._staleRoundTaken = false;
    this._backoff = PostInterface.BACKOFF_FIRST_SECONDS;
    this._retryWait = PostInterface.BACKOFF_FIRST_SECONDS;
    this._abort = null;
    this._blocked = null;
    this._stopped = null;
    this._checkRequested = false;
    this._pageHooks = null;
    this._watches = new Set();
  }

  onListenerError(name, error) {
    this.log('error', `a listener for "${name}" threw`, { error: String(error) });
  }

  get isRegistered() {
    return this.interfaceId !== null && this.sessionToken !== null;
  }

  get isUp() {
    return this._up === true;
  }

  get isDown() {
    return this._up === false;
  }

  /** Why the node's answer stopped this interface (the sentence `stopped` said), or null. */
  get stoppedReason() {
    return this._stopped;
  }

  /** Null before disconnect(); then a promise that settles once its last send has ended and the goodbye is sent. */
  get lastSend() {
    return this._closing;
  }

  // ---- the endpoint's side ------------------------------------------------

  /** Called by Endpoint.attach(): `sink` has receive(raw), lost(report) and carried(hashes). */
  connect(sink) {
    this.sink = sink;
  }

  /**
   * Takes a packet for the next exchange, in order (§14). Throws when it
   * cannot: a packet longer than the node takes (it would refuse the whole
   * upload with it), and any packet while the interface is down, stopped,
   * blocked or disconnected; nothing of such a packet is sent.
   */
  send(raw, hashHex) {
    if (raw.length > this.maxPacketBytes) {
      throw new ReticulumError('too-long', `a packet of ${raw.length} bytes is longer than the node takes (${this.maxPacketBytes})`);
    }
    if (this._closed) throw new ReticulumError('no-interface', 'the interface was disconnected');
    if (this._stopped !== null || this._blocked !== null) throw new ReticulumError('no-interface', this._stopped ?? this._blocked);
    if (this._up === false) throw new ReticulumError('no-interface', 'the exchange with the PHP node is down');
    this._queue.push({ raw, hash: hashHex });
    this._flushIfIdle();
  }

  // ---- starting and ending --------------------------------------------------

  /**
   * Registers, then exchanges (§14 "Starting"). Never rejects: a failed
   * registration is a down interface that tries again after the backoff, or
   * at once on check().
   */
  start() {
    if (this._stopped !== null || this._closing || this._running) return Promise.resolve();
    this._running = true;
    this._up = null;
    this._downReported = false;
    this._clearSession();
    this._hookPage();
    this.log('info', `[post] starting with ${this.url}`, {});
    return this._flushIfIdle();
  }

  // pagehide: the goodbye (not when the page goes into the back/forward
  // cache); online, visible again, pageshow from the cache: check().
  _hookPage() {
    const page = this.page;
    if (this._pageHooks || !page || typeof page.addEventListener !== 'function') return;
    this._pageHooks = [
      [page, 'pagehide', (event) => { if (!event || !event.persisted) this.goodbye(); }],
      [page, 'pageshow', (event) => { if (event && event.persisted) this.check('pageshow'); }],
      [page, 'online', () => this.check('online')],
    ];
    const doc = page.document;
    if (doc && typeof doc.addEventListener === 'function') {
      this._pageHooks.push([doc, 'visibilitychange', () => { if (doc.visibilityState === 'visible') this.check('visible'); }]);
    }
    for (const [target, type, fn] of this._pageHooks) target.addEventListener(type, fn);
  }

  _unhookPage() {
    for (const [target, type, fn] of this._pageHooks ?? []) target.removeEventListener(type, fn);
    this._pageHooks = null;
  }

  /**
   * §7: the goodbye, as a beacon (a text/plain body) where there is one,
   * otherwise a fetch with keepalive. Its answer cannot be read, so the
   * node's stale sweep stays the backstop.
   */
  goodbye() {
    if (!this.isRegistered) return false;
    const url = `${this.url}/v1/interfaces/goodbye`;
    const body = JSON.stringify({ interface_id: this.interfaceId, session_token: this.sessionToken });
    try {
      if (this.beacon) return this.beacon(url, new Blob([body], { type: 'text/plain' }));
      if (this.fetch) {
        const sentAt = this.clock.now();
        // NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged (spec/POST.md §14).
        const watch = this._watch('goodbye');
        this.fetch(url, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body, keepalive: true }).then(
          (resp) => {
            this._unwatch(watch);
            this._answered('goodbye', sentAt, resp && resp.status);
          },
          () => this._unwatch(watch),
        );
        return true;
      }
    } catch (error) {
      this.log('warn', `[post] the goodbye failed: ${error.message}`, {});
    }
    return false;
  }

  /**
   * Stops: nothing new is asked of the node, but what is queued is sent
   * first (after the exchange in flight), and the goodbye after it. A
   * registration in flight is aborted. `lastSend` says when it has ended.
   */
  disconnect() {
    if (this._closing) return this._closing;
    this._running = false;
    if (!this.isRegistered && this._abort) this._abort.abort();
    this._cancelTimer();
    this._closing = this._sendLast(this._inFlight ? this._run : null);
    return this._closing;
  }

  async _sendLast(inFlight) {
    let outcome = inFlight ? await inFlight : 'ok';
    while ((outcome === 'ok' || outcome === 'aborted') && this.isRegistered && this._queue.length > 0) {
      outcome = await this._runExchange();
    }
    this._closed = true;
    const left = this._queue.splice(0);
    if (left.length > 0) {
      // §14: still queued when the interface was disconnected: lost, and never sent.
      const why = this.isRegistered ? 'the exchange before them failed' : 'no session to send them in';
      this._lose(left, `queued at disconnect() and not sent: ${why}`, { unsent: left });
    }
    this._unhookPage();
    this.goodbye();
  }

  /**
   * The page may not reach the node (its Content-Security-Policy blocks the
   * URL): stop for good, with no goodbye, and refuse every packet from now on.
   */
  block(reason) {
    this._blocked = reason;
    this._running = false;
    this._unhookPage();
    if (this._abort) this._abort.abort();
    this._cancelTimer();
    this._up = false;
    const queued = this._queue.splice(0);
    this._lose(queued, reason, { unsent: queued });
  }

  /**
   * The network may have changed under the page: exchange now. An exchange in
   * flight is aborted (a fetch has no deadline of its own); its packets are
   * reported lost, marked abandoned, since the node may have taken them.
   */
  check(reason) {
    if (this._closing) {
      if (this._abort) this._abort.abort();
      return;
    }
    if (!this._running) return;
    this.log('info', `[post] check (${reason})`, {});
    this._checkRequested = true;
    if (this._abort) {
      this._abort.abort();
      return;
    }
    this._flushIfIdle();
  }

  // ---- the cadence (§14) ----------------------------------------------------

  _cancelTimer() {
    if (this._timer) this._timer.cancel();
    this._timer = null;
  }

  /**
   * One exchange at a time: at once while there is work (packets queued,
   * acknowledgements owed, a check), but never more than 16 in a row; then
   * the idle interval. After a failure, the backoff. A 401 registers again
   * at once, once per run.
   */
  async _flushIfIdle() {
    if (!this._running) return;
    if (this._inFlight) {
      this._pending = true;
      return;
    }
    this._cancelTimer();
    let immediate = 0;
    let outcome;
    let reregistered = false;
    let again;
    do {
      this._pending = false;
      this._checkRequested = false;
      this._run = this._runExchange();
      outcome = await this._run;
      immediate++;
      again = outcome === 'session-lost' && !reregistered;
      if (again) reregistered = true;
    } while (
      this._running &&
      immediate < PostInterface.MAX_IMMEDIATE_EXCHANGES &&
      (again || this._checkRequested || (outcome === 'ok' && (this._pending || this._queue.length > 0 || this._acks.length > 0)))
    );
    if (immediate >= PostInterface.MAX_IMMEDIATE_EXCHANGES && this._running) {
      this.log('warn', `[post] ${immediate} exchanges in a row with work still waiting; waiting the idle interval`, {});
    }
    if (this._running) {
      const secondLoss = outcome === 'session-lost' && !again;
      if (secondLoss) this._backOff();
      const wait = outcome === 'failed' || secondLoss ? this._retryWait : this.idleSeconds;
      this._timer = this.clock.after(wait, () => {
        this._timer = null;
        this._flushIfIdle();
      });
    }
  }

  /** Registers when there is no session, then exchanges. Gives ok, failed, aborted, session-lost or stopped. */
  async _runExchange() {
    if (this._inFlight) return 'failed';
    this._inFlight = true;
    const abort = new AbortController();
    this._abort = abort;
    const batch = { entries: [], ackIds: [], firstOfSignedSession: false };
    try {
      if (!this.isRegistered) await this._register(abort.signal);
      await this._exchange(abort.signal, batch);
      if (this._running) {
        this._backoff = PostInterface.BACKOFF_FIRST_SECONDS; // any success resets it
        this._markUp();
      }
      return 'ok';
    } catch (error) {
      if (!this._running) {
        const outcome = abort.signal.aborted ? 'aborted' : 'failed';
        if (this._closing && batch.entries.length > 0) {
          // §14: the batch of an exchange that failed is lost (it may have
          // reached the node); one a check gave up on is lost, abandoned.
          this._lose(batch.entries, outcome === 'aborted' ? 'an exchange after disconnect() was ended by a check' : `an exchange after disconnect() failed (${error.message})`, { abandoned: outcome === 'aborted' });
        }
        return outcome;
      }
      this._acks.unshift(...batch.ackIds); // never acknowledged, so still owed
      if (error instanceof Stop) {
        this._stop(error.stopReason, error.message, batch.entries);
        return 'stopped';
      }
      if (abort.signal.aborted) {
        this._lose(batch.entries, 'the exchange was abandoned by a check', { abandoned: true });
        return 'aborted';
      }
      if (error.status === 401 && batch.firstOfSignedSession) {
        this._stop(PostInterface.STOP_DROPPED, 'the first exchange of a new signed session was answered 401', batch.entries);
        return 'stopped';
      }
      this.log('warn', `[post] the exchange failed: ${error.message}`, {});
      this._markDown(error.message);
      const queued = this._queue.splice(0);
      this._lose([...batch.entries, ...queued], error.message, { unsent: queued });
      if (error.status === 401) {
        this.log('info', '[post] the session was lost (401); registering again', {});
        this._clearSession();
        return 'session-lost';
      }
      this._backOff();
      return 'failed';
    } finally {
      this._inFlight = false;
      if (this._abort === abort) this._abort = null;
    }
  }

  /** The backoff (§14): 2 s after the first failure, twice as long after each further one, up to 5 minutes. */
  _backOff() {
    this._retryWait = this._backoff;
    this._backoff = Math.min(this._backoff * 2, PostInterface.BACKOFF_CAP_SECONDS);
    this.log('warn', `[post] next attempt in ${this._retryWait} s, or at once when the page comes back online or into view`, {});
  }

  _markUp() {
    this._downReported = false;
    if (this._up === true) return;
    this._up = true;
    this.log('info', '[post] up', {});
    this.emit('up');
  }

  _markDown(reason) {
    this._up = false;
    if (this._downReported) return;
    this._downReported = true;
    this.emit('down', reason);
  }

  /** §14 "Stops": the stopped state first, then down if it was not, then why, once; the packets it held are lost. */
  _stop(reason, detail, entries = []) {
    if (this._stopped !== null) return;
    this._stopped = reason;
    this._running = false;
    this._unhookPage();
    this._cancelTimer();
    for (const watch of [...this._watches]) this._unwatch(watch);
    this._up = false;
    this._clearSession();
    this.log('warn', `[post] stopped (${detail}): ${reason}`, {});
    this._markDown(reason);
    this.emit('stopped', reason);
    const queued = this._queue.splice(0);
    this._lose([...entries, ...queued], reason, { unsent: queued });
  }

  /** Reports packets that will never leave, by their full hashes (§14 "Lost packets"). */
  _lose(entries, reason, { abandoned = false, unsent = [] } = {}) {
    if (entries.length === 0) return;
    const report = { hashes: entries.map((e) => e.hash), abandoned, unsent: unsent.map((e) => e.hash), reason };
    this.log('warn', `[post] ${entries.length} packet(s) lost: ${reason}`, { abandoned });
    if (this.sink) this.sink.lost(report);
    this.emit('lost', report);
  }

  // ---- registration (§3, §4) ------------------------------------------------

  async _register(signal) {
    const publicKey = toHex(this.identity.publicKey);
    for (;;) {
      this.log('info', `[post] registering "${this.name}" with ${this.url}: asking for a challenge`, {});
      const asked = await this._request('/v1/interfaces/challenge', { public_key: publicKey }, signal, 'challenge');
      this._throwIfGone();
      if (asked.status === 404) {
        this.log('info', '[post] the node answered the challenge 404: it has no signed registration, so this interface registers the legacy way', {});
        return this._registerLegacy(signal);
      }
      this._throwUnlessAnswered(asked, 'challenge');
      if (!asked.ok) throw new Stop(this._refusalReason(asked), this._describe('challenge', asked));
      if (!asked.json || typeof asked.json !== 'object') throw this._notJson('challenge', asked);
      const challenge = this._challengeFrom(asked.json);
      if (challenge === null) throw new Stop(PostInterface.STOP_BAD_ANSWER, `the answer to the challenge (HTTP ${asked.status}) is not a challenge for ${this.identity.hashHex}`);
      const { body } = await signRegistration(this.identity, { name: this.name, bitrate: PostInterface.BITRATE, mtu: PostInterface.MTU, mode: this.mode }, challenge);
      const answer = await this._request('/v1/interfaces/register', body, signal, 'registration');
      this._throwIfGone();
      if (answer.status === 409 && answer.code === 'stale_challenge') {
        // §4.4: one new challenge and one more registration, and only one.
        if (this._staleRoundTaken) throw new Stop(PostInterface.STOP_STALE_CHALLENGE, 'the registration was answered 409 stale_challenge twice');
        this._staleRoundTaken = true;
        this.log('info', '[post] the registration was answered 409 stale_challenge: one new challenge and one more registration', {});
        continue;
      }
      this._throwUnlessAnswered(answer, 'registration');
      if (!answer.ok) throw new Stop(this._refusalReason(answer), this._describe('registration', answer));
      if (!answer.json || typeof answer.json !== 'object') throw this._notJson('registration', answer);
      const session = await this._sessionFrom(answer.json);
      if (session.problem) throw new Stop(PostInterface.STOP_BAD_ANSWER, `the answer to the registration (HTTP ${answer.status}): ${session.problem}`);
      this._startSession(session.interfaceId, session.token, answer.json, 'signed');
      return;
    }
  }

  /** §4.5: unsigned, only at a node whose challenge answered 404; the token comes in plain text. */
  async _registerLegacy(signal) {
    const answer = await this._request(
      '/v1/interfaces/register',
      {
        name: this.name,
        bitrate: PostInterface.BITRATE,
        mtu: PostInterface.MTU,
        metadata: { client: 'rns-js', implementation: 'PostInterface', mode: this.mode, identity_hash: this.identity.hashHex },
      },
      signal,
      'registration',
    );
    this._throwIfGone();
    if (isRefusal(answer.status)) throw new Stop(this._refusalReason(answer), this._describe('legacy registration', answer));
    this._throwUnlessAnswered(answer, 'registration');
    const json = answer.json;
    if (!json || typeof json.interface_id !== 'string' || json.interface_id === '' || typeof json.session_token !== 'string' || json.session_token === '') {
      throw failure(`the answer to the registration (HTTP ${answer.status}) carries no session`, answer.status);
    }
    this._startSession(json.interface_id, json.session_token, json, 'legacy');
  }

  _challengeFrom(json) {
    if (json.status !== 'challenge' || json.version !== 1) return null;
    if (json.identity_hash !== this.identity.hashHex) return null;
    return isLowerHex(json.challenge, 96) ? json.challenge : null;
  }

  // §4.6: the answer's identity hash must be ours and its token must decrypt
  // to 64 lower-case hex; a plaintext token is never read.
  async _sessionFrom(json) {
    if (json.identity_hash !== this.identity.hashHex) return { problem: 'it names another identity hash' };
    const interfaceId = json.interface_id;
    if (typeof interfaceId !== 'string' || interfaceId.length === 0 || interfaceId.length > 64) return { problem: 'it has no interface id' };
    const token = await decryptSessionToken(this.identity, json.session_token_encrypted);
    if (token === null) return { problem: 'its session token does not decrypt to this identity' };
    return { interfaceId, token };
  }

  _startSession(interfaceId, token, json, how) {
    this.interfaceId = interfaceId;
    this.sessionToken = token;
    this.maxBatchPackets = json.max_batch_packets || 64;
    this.maxPacketBytes = json.max_packet_bytes || PostInterface.MAX_PACKET_BYTES;
    this.idleSeconds = (json.idle_exchange_interval_ms || 1000) / 1000;
    this._up = null;
    this._firstOfSession = true;
    this._sessionSigned = how === 'signed';
    this._staleRoundTaken = false;
    this._backoff = PostInterface.BACKOFF_FIRST_SECONDS; // any success resets it
    this.log('info', `[post] registered (${how}): ${interfaceId.slice(0, 8)}…, idle ${this.idleSeconds} s`, {}); // never the token
    this.emit('registered');
  }

  _clearSession() {
    this.interfaceId = null;
    this.sessionToken = null;
  }

  _throwIfGone() {
    if (!this._running) throw new Error('answered after the interface stopped');
  }

  /** A status that is neither 2xx nor 4xx (a 5xx) on the challenge or registration is a failure: the backoff. */
  _throwUnlessAnswered(answer, what) {
    if (answer.ok || isRefusal(answer.status)) return;
    throw failure(`the node answered the ${what} HTTP ${answer.status}${answer.code ? ` ${answer.code}` : ''}`, answer.status);
  }

  _refusalReason(answer) {
    if (answer.code === 'session_superseded') return PostInterface.STOP_SUPERSEDED;
    if (answer.code === 'stale_challenge') return PostInterface.STOP_STALE_CHALLENGE;
    return answer.message ?? PostInterface.STOP_REFUSED;
  }

  /** A 2xx whose body is not JSON (a captive portal's page): no protocol answer, a failure; no hex run of 32 or more is logged. */
  _notJson(what, answer) {
    const excerpt = answer.text.replace(/[0-9a-fA-F]{32,}/g, '[hex]').slice(0, 200);
    this.log('error', `[post] the answer to the ${what} is not JSON (HTTP ${answer.status}, ${answer.text.length} bytes): ${excerpt}`, {});
    return failure(`the answer to the ${what} is not JSON`, answer.status);
  }

  _describe(what, answer) {
    return `the node answered the ${what} HTTP ${answer.status}${answer.code ? ` ${answer.code}` : ''}`;
  }

  // ---- the exchange (§5) ----------------------------------------------------

  async _exchange(signal, batch) {
    if (!this.isRegistered) return;
    const entries = this._queue.splice(0, this.maxBatchPackets);
    const ackIds = this._acks.splice(0);
    batch.entries = entries;
    batch.ackIds = ackIds;
    const body = {
      interface_id: this.interfaceId,
      session_token: this.sessionToken,
      ack_batch_ids: ackIds,
      max_packets: this.maxBatchPackets,
      packets: entries.map((e) => toBase64(e.raw)),
    };
    if (entries.length > 0) body.batch_id = `web-${Math.round(this.clock.now() * 1000)}-${++this._batchSeq}`;
    batch.firstOfSignedSession = this._firstOfSession && this._sessionSigned;
    this._firstOfSession = false;
    const answer = await this._request('/v1/interfaces/exchange', body, signal, 'exchange');
    if (answer.status === 409 && answer.code === 'session_superseded') throw new Stop(PostInterface.STOP_SUPERSEDED, this._describe('exchange', answer));
    if (!answer.ok) throw failure(`HTTP ${answer.status}${answer.code ? ` ${answer.code}` : ''}`, answer.status);
    const json = answer.json;
    if (!json || typeof json !== 'object') throw this._notJson('exchange', answer);
    // Landed after disconnect(): the delivery batch is left unacknowledged for
    // the next session of this identity rather than fed into a stopped stack.
    if (!this._running) return;
    if (this.sink && entries.length > 0) this.sink.carried(entries.map((e) => e.hash));
    const delivered = Array.isArray(json.delivery_packets) ? json.delivery_packets : [];
    for (const text of delivered) {
      if (typeof text !== 'string' || text === '') continue;
      const raw = fromBase64(text);
      if (raw && this.sink) this.sink.receive(raw);
    }
    if (delivered.length > 0 && typeof json.delivery_batch_id === 'string' && json.delivery_batch_id) this._acks.push(json.delivery_batch_id);
    if (json.idle_exchange_interval_ms) this.idleSeconds = json.idle_exchange_interval_ms / 1000;
  }

  // ---- HTTP -----------------------------------------------------------------

  /**
   * One POST to the node, watched from its send and timed to its answer
   * (§14 "The answer watch"). Resolves with `{ status, ok, json, code,
   * message, text }` whatever the status; rejects only when there is no
   * answer (the network, or an abort).
   */
  async _request(path, body, signal, what) {
    const sentAt = this.clock.now();
    // NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged (spec/POST.md §14).
    const watch = this._watch(what);
    let resp;
    let text;
    try {
      resp = await this.fetch(this.url + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal });
      text = await resp.text();
    } finally {
      this._unwatch(watch);
    }
    // NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged (spec/POST.md §14).
    this._answered(what, sentAt, resp.status);
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    const code = json && typeof json.error === 'string' && ERROR_CODE.test(json.error) ? json.error : null;
    const message = json && typeof json.message === 'string' && json.message.trim() ? json.message.replace(/\s+/g, ' ').trim().slice(0, 300) : null;
    return { status: resp.status, ok: resp.ok, json, code, message, text };
  }

  // The 5-second rule: a request with no answer 5 s after its send is said, once; the watch
  // decides nothing and ends at the answer, an abort or a stop.
  _watch(what) {
    const watch = { timer: null };
    watch.timer = this.clock.after(PostInterface.ANSWER_SECONDS + 0.001, () => {
      watch.timer = null;
      this._watches.delete(watch);
      // NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged (spec/POST.md §14).
      this.log('error', `Too slow: the ${what} request to the PHP node has no answer ${PostInterface.ANSWER_SECONDS} s after it was sent; its answer, or its own failure, decides it`, {});
    });
    this._watches.add(watch);
    return watch;
  }

  _unwatch(watch) {
    if (watch.timer) watch.timer.cancel();
    watch.timer = null;
    this._watches.delete(watch);
  }

  // The 5-second rule: an answer later than 5 s is a violation, said with its time; the answer still decides.
  _answered(what, sentAt, status) {
    const waited = this.clock.now() - sentAt;
    if (waited > PostInterface.ANSWER_SECONDS) {
      // NEVER REMOVE EVER: an answer from the PHP node later than 5 s, or none by then, is logged (spec/POST.md §14).
      this.log('error', `Too slow: the ${what} request to the PHP node was answered (HTTP ${status}) ${waited.toFixed(3)} s after it was sent`, {});
    }
  }
}
