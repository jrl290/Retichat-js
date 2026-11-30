// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Message stamps that take work (LXMF_BEHAVIOUR.md §8.4): made one at a time,
// in the order they were asked for. The work runs in a Web Worker
// (stamp_worker.js), so the page stays responsive however long it takes;
// where there is no Worker (Node, the tests) it runs on the page, yielding
// now and then. There is no highest cost (§8.4): only cancelling a stamp
// stops its work.

import { ReticulumError } from '../reticulum/errors.js';
import { findStamp, triesPerSecond, workblock, MESSAGE_STAMP_ROUNDS } from './stamps.js';

const REPORT_MS = 250; // how often the work's progress is told, on the page

/** A Worker running stamp_worker.js, or null where there are no Workers. */
export function browserStampWorker() {
  if (typeof Worker === 'undefined') return null;
  return new Worker(new URL('./stamp_worker.js', import.meta.url), { type: 'module' });
}

export class StampMaker {
  /**
   * `worker` makes the Worker for the work, or gives null for none, so the
   * work runs on the page (by default a Web Worker where there is one).
   * `random` gives the tries made on the page; `log(level, line)` hears of
   * a worker that could not run.
   */
  constructor({ worker = browserStampWorker, random = undefined, log = () => {} } = {}) {
    this._makeWorker = worker;
    this._random = random;
    this._log = log;
    this._queue = [];
    this._current = null;
    this._worker = undefined; // undefined: not made yet; null: none to be had
    this._ids = 0;
    this._measured = null;
  }

  /**
   * How fast stamps are made here (§8.4's estimate): `{ triesPerSecond,
   * workblockSeconds }`, measured over about `ms` of tries, in a worker of
   * its own so that a stamp being made is not held up, or on the page where
   * there is no Worker; kept, and measured again when `fresh` (a page in the
   * background runs slower than one in front).
   */
  measure({ ms = 300, fresh = false } = {}) {
    if (fresh) this._measured = null;
    if (!this._measured) {
      this._measured = this._measureNow(ms).catch((error) => {
        this._measured = null;
        throw error;
      });
    }
    return this._measured;
  }

  async _measureNow(ms) {
    let worker = null;
    try {
      worker = this._makeWorker ? this._makeWorker() : null;
    } catch {
      worker = null;
    }
    if (worker) {
      try {
        return await new Promise((resolve, reject) => {
          worker.addEventListener('message', ({ data }) => (data?.measured ? resolve(data.measured) : data?.error ? reject(new Error(data.error)) : null));
          worker.addEventListener('error', (event) => reject(new Error(event?.message || 'the stamp worker did not run')));
          worker.postMessage({ id: 0, measure: ms });
        });
      } catch (error) {
        this._log('warn', `the stamp speed could not be measured in a worker (${error.message}): measured on the page`);
      } finally {
        worker.terminate();
      }
    }
    const started = performance.now();
    const block = await workblock(new Uint8Array(32).fill(7), MESSAGE_STAMP_ROUNDS);
    const workblockSeconds = (performance.now() - started) / 1000;
    return { triesPerSecond: triesPerSecond(block, { ms, random: this._random }), workblockSeconds };
  }

  /** The average time a stamp of `cost` takes here, in seconds, once measured: 2^cost tries, and the workblock (§8.1). */
  async estimateSeconds(cost, { fresh = false } = {}) {
    const { triesPerSecond: rate, workblockSeconds } = await this.measure({ fresh });
    return 2 ** cost / rate + workblockSeconds;
  }

  /** How many stamps are waiting or being made. */
  get pending() {
    return this._queue.length + (this._current ? 1 : 0);
  }

  /**
   * Makes a stamp of `cost` over the workblock of `material` (`rounds`
   * rounds; a message stamp's 3,000 by default). Gives `{ done, cancel(why)
   * }`: `done` gives the stamp, or rejects 'cancelled' once `cancel` was
   * called, and a cancelled stamp's work stops. `onProgress(tries)` hears 0
   * when its work starts, then how many tries it has made, about four times
   * a second; a stamp of cost c takes 2^c tries on average.
   */
  make(material, cost, rounds = MESSAGE_STAMP_ROUNDS, { onProgress = null } = {}) {
    const job = { id: ++this._ids, material, cost, rounds, settled: false, stop: null, onProgress };
    job.done = new Promise((resolve, reject) => {
      job.resolve = (stamp) => {
        if (job.settled) return;
        job.settled = true;
        resolve(stamp);
      };
      job.reject = (error) => {
        if (job.settled) return;
        job.settled = true;
        reject(error);
      };
    });
    job.done.catch(() => {});
    this._queue.push(job);
    this._next();
    return { done: job.done, cancel: (why) => this._cancel(job, why) };
  }

  _next() {
    if (this._current || !this._queue.length) return;
    const job = this._queue.shift();
    this._current = job;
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
      // Its work stops (the worker ended, or the page's loop at its next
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

  _run(job) {
    const worker = this._workerNow();
    return worker ? this._inWorker(worker, job) : this._here(job);
  }

  _inWorker(worker, job) {
    return new Promise((resolve, reject) => {
      const forget = () => {
        worker.removeEventListener('message', onMessage);
        worker.removeEventListener('error', onError);
      };
      const onMessage = ({ data }) => {
        if (data?.id !== job.id) return;
        if (data.tries !== undefined && data.stamp === undefined && data.error === undefined) {
          if (!job.settled && job.onProgress) job.onProgress(data.tries);
          return;
        }
        forget();
        if (data.error) reject(new ReticulumError('failed', `the stamp could not be made: ${data.error}`));
        else resolve(new Uint8Array(data.stamp));
      };
      // A worker that cannot run (its script did not load): this stamp, and
      // every one after it, is made on the page instead.
      const onError = (event) => {
        forget();
        event?.preventDefault?.();
        this._log('warn', `the stamp worker failed (${event?.message || 'it did not run'}): stamps are made on the page`);
        worker.terminate();
        this._worker = null;
        this._here(job).then(resolve, reject);
      };
      // Ending the worker stops its work; the next stamp gets a new one.
      job.stop = (error) => {
        forget();
        worker.terminate();
        if (this._worker === worker) this._worker = undefined;
        reject(error);
      };
      worker.addEventListener('message', onMessage);
      worker.addEventListener('error', onError);
      worker.postMessage({ id: job.id, material: job.material, cost: job.cost, rounds: job.rounds });
    });
  }

  async _here(job) {
    const abort = new AbortController();
    job.stop = (error) => abort.abort(error);
    const tell = (tries) => {
      if (!job.settled && job.onProgress) job.onProgress(tries);
    };
    tell(0);
    const block = await workblock(job.material, job.rounds, { signal: abort.signal });
    let told = performance.now();
    return findStamp(block, job.cost, {
      random: this._random,
      signal: abort.signal,
      onTries: (tries) => {
        const now = performance.now();
        if (now - told < REPORT_MS) return;
        told = now;
        tell(tries);
      },
    });
  }
}
