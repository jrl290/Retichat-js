// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Stamps that take work (LXMF_BEHAVIOUR.md §8.3, §8.4): made one at a time,
// in the order they were asked for. The work runs in Web Workers
// (stamp_worker.js), so the page stays responsive however long it takes,
// and a page in the background does not hold it back. One worker makes the
// workblock; a long search is spread over as many workers as the browser
// reports cores, each searching with the workblock's state. Where there is
// no Worker (Node, the tests, and the session's shared worker in Chrome
// and Safari, which cannot start one) it runs on the thread it is on, in
// slices. The maker has no highest cost: whoever asks decides (the client's
// maxStampCost), and cancelling a stamp stops its work.

import { ReticulumError } from '../reticulum/errors.js';
import { findStamp, triesPerSecond, workblock, MESSAGE_STAMP_ROUNDS } from './stamps.js';

/**
 * The cost from which a search is spread over all the workers: 2^20 tries on
 * average, 1.4 s on one worker on a Pixel 5 (740,000 tries a second in
 * Chrome's engine) and 0.4 s on its eight. Spread, the same tries take about
 * twice the processor time there, since its cores are not all as fast (the
 * eight together make 3.9 times one worker's tries), and each worker takes
 * 0.07 to 0.18 s to start. A shorter search stays on one worker.
 */
export const SPREAD_COST = 20;

/** A Worker running stamp_worker.js, or null where there are no Workers. */
export function browserStampWorker() {
  if (typeof Worker === 'undefined') return null;
  return new Worker(new URL('./stamp_worker.js', import.meta.url), { type: 'module' });
}

/** The cores the browser reports: the workers a long search is spread over. */
export function browserCores() {
  return globalThis.navigator?.hardwareConcurrency || 1;
}

export class StampMaker {
  /**
   * `worker` makes a Worker for the work, or gives null for none, so the
   * work runs on the page (by default a Web Worker where there is one). A
   * search of `spreadFrom` or more is spread over `workers` of them. `random`
   * gives the tries made on the page; `log(level, line)` hears of a worker
   * that could not run.
   */
  constructor({ worker = browserStampWorker, workers = browserCores(), spreadFrom = SPREAD_COST, random = undefined, log = () => {} } = {}) {
    this._makeWorker = worker;
    this._workers = Math.max(1, Math.floor(workers) || 1);
    this._spreadFrom = spreadFrom;
    this._random = random;
    this._log = log;
    this._queue = [];
    this._current = null;
    this._worker = undefined; // undefined: not made yet; null: none to be had
    this._ids = 0;
    this._measured = new Map(); // by the number of workers measured
  }

  /**
   * How fast stamps are made here (§8.4's estimate): `{ triesPerSecond,
   * workblockSeconds }`, measured over about `ms` of tries, in a worker of
   * its own so that a stamp being made is not held up, or on the page where
   * there is no Worker; with `spread`, in all the workers a long search is
   * spread over, at once, their tries together. Kept, and measured again
   * when `fresh` (a page in the background runs slower than one in front).
   */
  measure({ ms = 300, fresh = false, spread = false } = {}) {
    // On the page there is one thread, however many cores there are.
    const count = spread && this._workerNow() ? this._workers : 1;
    if (fresh) this._measured.delete(count);
    if (!this._measured.has(count)) {
      this._measured.set(count, this._measureNow(ms, count).catch((error) => {
        this._measured.delete(count);
        throw error;
      }));
    }
    return this._measured.get(count);
  }

  async _measureNow(ms, count) {
    const workers = [];
    try {
      while (workers.length < count) {
        const worker = this._makeWorker ? this._makeWorker() : null;
        if (!worker) break;
        workers.push(worker);
      }
    } catch {
      // Measured in the workers that could be made, or on the page.
    }
    if (workers.length) {
      try {
        const each = await Promise.all(workers.map((worker) => new Promise((resolve, reject) => {
          worker.addEventListener('message', ({ data }) => (data?.measured ? resolve(data.measured) : data?.error ? reject(new Error(data.error)) : null));
          worker.addEventListener('error', (event) => reject(new Error(event?.message || 'the stamp worker did not run')));
          worker.postMessage({ id: 0, measure: ms });
        })));
        // One worker makes a stamp's workblock: the fastest one's time.
        return {
          triesPerSecond: each.reduce((sum, measured) => sum + measured.triesPerSecond, 0),
          workblockSeconds: Math.min(...each.map((measured) => measured.workblockSeconds)),
        };
      } catch (error) {
        this._log('warn', `the stamp speed could not be measured in a worker (${error.message}): measured on the page`);
      } finally {
        for (const worker of workers) worker.terminate();
      }
    }
    const started = performance.now();
    const block = await workblock(new Uint8Array(32).fill(7), MESSAGE_STAMP_ROUNDS);
    const workblockSeconds = (performance.now() - started) / 1000;
    return { triesPerSecond: triesPerSecond(block, { ms, random: this._random }), workblockSeconds };
  }

  /**
   * The average time a stamp of `cost` takes here, in seconds, once
   * measured: 2^cost tries at the rate of the workers its search runs on,
   * and the workblock (§8.1).
   */
  async estimateSeconds(cost, { fresh = false } = {}) {
    const { triesPerSecond: rate, workblockSeconds } = await this.measure({ fresh, spread: this._spreads(cost) });
    return 2 ** cost / rate + workblockSeconds;
  }

  /** How many stamps are waiting or being made. */
  get pending() {
    return this._queue.length + (this._current ? 1 : 0);
  }

  /**
   * Makes a stamp of `cost` over the workblock of `material` (`rounds`
   * rounds; a message stamp's 3,000 by default, a propagation stamp's
   * 1,000). Gives `{ done, started, cancel(why) }`: `done` gives the stamp,
   * or rejects 'cancelled' once `cancel` was called, and a cancelled stamp's
   * work stops. `started` gives the time its work started (ms since the
   * epoch, LXMF_BEHAVIOUR.md §8.5), once the stamps before it in line are
   * made; it rejects as `done` does when the stamp is cancelled first.
   */
  make(material, cost, rounds = MESSAGE_STAMP_ROUNDS) {
    const job = { id: ++this._ids, material, cost, rounds, settled: false, stop: null };
    job.started = new Promise((resolve, reject) => {
      job.start = resolve;
      job.unstarted = reject;
    });
    job.started.catch(() => {});
    job.done = new Promise((resolve, reject) => {
      job.resolve = (stamp) => {
        if (job.settled) return;
        job.settled = true;
        resolve(stamp);
      };
      job.reject = (error) => {
        if (job.settled) return;
        job.settled = true;
        job.unstarted(error);
        reject(error);
      };
    });
    job.done.catch(() => {});
    this._queue.push(job);
    this._next();
    return { done: job.done, started: job.started, cancel: (why) => this._cancel(job, why) };
  }

  _next() {
    if (this._current || !this._queue.length) return;
    const job = this._queue.shift();
    this._current = job;
    job.start(Date.now());
    this._run(job)
      .then(job.resolve, job.reject)
      .finally(() => {
        if (this._current === job) this._current = null;
        this._next();
      });
  }

  _cancel(job, why = 'the stamp was cancelled') {
    if (job.settled) return false;
    const error = new ReticulumError('cancelled', why);
    const queued = this._queue.indexOf(job);
    if (queued >= 0) this._queue.splice(queued, 1);
    if (this._current === job) {
      // Its work stops (the workers ended, or the page's loop at its next
      // check), and the next stamp starts now.
      if (job.stop) job.stop(error);
      this._current = null;
    }
    job.reject(error);
    this._next();
    return true;
  }

  _workerNow() {
    if (this._worker === undefined) {
      try {
        this._worker = this._makeWorker ? this._makeWorker() : null;
      } catch (error) {
        this._log('warn', `no stamp worker (${error.message}): stamps are made on the page`);
        this._worker = null;
      }
    }
    return this._worker;
  }

  _spreads(cost) {
    return this._workers > 1 && cost >= this._spreadFrom;
  }

  _run(job) {
    const worker = this._workerNow();
    return worker ? this._inWorker(worker, job) : this._here(job);
  }

  _inWorker(worker, job) {
    return new Promise((resolve, reject) => {
      // The helpers of a long search start now, while `worker` makes the
      // workblock, and search once it sends the workblock's state.
      const helpers = this._spreads(job.cost) ? this._helpers() : [];
      const listening = new Map(); // each worker at the job, and how to stop listening to it
      let over = false;
      const listen = (to, onMessage, onError) => {
        to.addEventListener('message', onMessage);
        to.addEventListener('error', onError);
        listening.set(to, () => {
          to.removeEventListener('message', onMessage);
          to.removeEventListener('error', onError);
        });
      };
      const drop = (helper) => {
        listening.get(helper)?.();
        listening.delete(helper);
        helper.terminate();
      };
      // The job is over: the workers still searching end, and `keep`, the
      // one that answered and is idle now, takes the next job.
      const end = (keep = null) => {
        over = true;
        for (const [to, forget] of listening) {
          forget();
          if (to !== keep) to.terminate();
        }
        if (this._worker === worker) this._worker = keep ?? undefined;
      };
      const answer = (from, data) => {
        end(from);
        if (data.error) reject(new ReticulumError('failed', `the stamp could not be made: ${data.error}`));
        else resolve(new Uint8Array(data.stamp));
      };
      listen(worker, ({ data }) => {
        if (over || data?.id !== job.id) return;
        if (!data.state) return answer(worker, data);
        for (const helper of listening.keys()) {
          if (helper !== worker) helper.postMessage({ id: job.id, state: data.state, cost: job.cost });
        }
      }, (event) => {
        // A worker that cannot run (its script did not load): this stamp, and
        // every one after it, is made on the page instead.
        if (over) return;
        event?.preventDefault?.();
        this._log('warn', `the stamp worker failed (${event?.message || 'it did not run'}): stamps are made on the page`);
        end();
        this._worker = null;
        this._here(job).then(resolve, reject);
      });
      // A helper that fails is left out; the others go on.
      for (const helper of helpers) {
        listen(helper, ({ data }) => {
          if (over || data?.id !== job.id) return;
          if (!data.error) return answer(helper, data);
          this._log('warn', `a stamp worker failed (${data.error}): the others go on`);
          drop(helper);
        }, (event) => {
          event?.preventDefault?.();
          this._log('warn', `a stamp worker failed (${event?.message || 'it did not run'}): the others go on`);
          drop(helper);
        });
      }
      // Ending the workers stops the work; the next stamp gets a new worker.
      job.stop = (error) => {
        end();
        reject(error);
      };
      const message = { id: job.id, material: job.material, cost: job.cost, rounds: job.rounds };
      if (helpers.length) message.share = true;
      worker.postMessage(message);
    });
  }

  /** The workers that join a long search: `workers` less one, as many as can be made. */
  _helpers() {
    const helpers = [];
    while (helpers.length < this._workers - 1) {
      let helper = null;
      try {
        helper = this._makeWorker();
      } catch (error) {
        this._log('warn', `no more stamp workers (${error.message}): the search runs on ${helpers.length + 1}`);
      }
      if (!helper) break;
      helpers.push(helper);
    }
    return helpers;
  }

  async _here(job) {
    const abort = new AbortController();
    job.stop = (error) => abort.abort(error);
    const block = await workblock(job.material, job.rounds, { signal: abort.signal });
    return findStamp(block, job.cost, { random: this._random, signal: abort.signal });
  }
}
