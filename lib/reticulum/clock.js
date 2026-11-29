// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Time, in seconds since the Unix epoch, and timers. The library takes its
// clock from the Endpoint's options, so tests can run on virtual time.

/** The browser's own clock and timers. */
export const systemClock = Object.freeze({
  now() {
    return Date.now() / 1000;
  },
  /** Calls `fn` once, `seconds` from now; gives `{ cancel() }`. */
  after(seconds, fn) {
    const id = setTimeout(fn, Math.max(0, seconds * 1000));
    return { cancel: () => clearTimeout(id) };
  },
});

/**
 * Virtual time for tests: `now()` moves only when `advance()` or `set()`
 * moves it, and timers fire in order of their due time as it passes them.
 */
export class VirtualClock {
  constructor(start = 1790000000) {
    this.time = start;
    this._timers = [];
    this._seq = 0;
  }

  now() {
    return this.time;
  }

  after(seconds, fn) {
    const timer = { due: this.time + Math.max(0, seconds), seq: this._seq++, fn, cancelled: false };
    this._timers.push(timer);
    return { cancel: () => { timer.cancelled = true; } };
  }

  /** The due time of the next timer, or null. */
  nextDue() {
    let next = null;
    for (const t of this._timers) if (!t.cancelled && (next === null || t.due < next)) next = t.due;
    return next;
  }

  /** Fires every timer due at or before now; gives how many fired. */
  fireDue() {
    let fired = 0;
    for (;;) {
      const due = this._timers.filter((t) => !t.cancelled && t.due <= this.time).sort((a, b) => a.due - b.due || a.seq - b.seq);
      if (due.length === 0) break;
      const t = due[0];
      t.cancelled = true;
      this._timers = this._timers.filter((x) => !x.cancelled);
      t.fn();
      fired++;
    }
    return fired;
  }

  /** Moves time to `time` without firing anything. */
  set(time) {
    this.time = time;
  }
}
