// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The 5-second rule's watches (RETICULUM_BEHAVIOUR.md §2.7). Each starts
// when its action starts and logs once, at
// the moment 5 seconds have passed without what it waits for, so that an
// answer that comes late and one that never comes are both said; exactly 5
// seconds is within the rule. On a slow connection (§2.7 "Fast or slow")
// they log nothing. None of them decides anything.
//
//   ActionWatch    a link coming up, a path request answered, a packet
//                  proved, a request's response beginning
//   ProgressWatch  a transfer moving: from the advertisement, and again from
//                  each sign of progress, to the next sign of progress

export const RULE_SECONDS = 5;

// Just after the 5 seconds: exactly 5 is within the rule.
const JUST_AFTER = 0.001;

function violation(endpoint, message, details) {
  if (!endpoint.fastConnection) return false; // §2.7: no 5-second limit on a slow connection
  endpoint.log('error', `Too slow: ${message}`, details);
  return true;
}

export class ActionWatch {
  // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
  constructor(endpoint, what, details = {}) {
    this.endpoint = endpoint;
    this.what = what;
    this.details = details;
    this.startedAt = endpoint.clock.now();
    this.ended = false;
    this.timer = endpoint.clock.after(RULE_SECONDS + JUST_AFTER, () => {
      this.timer = null;
      if (this.ended) return;
      // NEVER REMOVE EVER: on a fast connection, 5 s without what this waits for is logged (RETICULUM_BEHAVIOUR.md §2.7).
      violation(this.endpoint, `${this.what}: nothing within ${RULE_SECONDS} s of its start`, { ...this.details });
    });
  }

  /** What the watch waits for came; nothing more is logged. */
  succeeded() {
    this._end();
  }

  /** The action ended another way (a failure, a close, the caller stopped waiting). */
  cancel() {
    this._end();
  }

  _end() {
    if (this.ended) return;
    this.ended = true;
    if (this.timer) this.timer.cancel();
    this.timer = null;
  }
}

export class ProgressWatch {
  // NEVER REMOVE EVER: on a fast connection, a transfer silent for more than 5 s is logged (RETICULUM_BEHAVIOUR.md §2.7).
  constructor(endpoint, what, details = {}) {
    this.endpoint = endpoint;
    this.what = what;
    this.details = details;
    this.last = endpoint.clock.now();
    this.reported = false;
    this.stopped = false;
    this.timer = null;
    this._arm(RULE_SECONDS + JUST_AFTER);
  }

  _arm(seconds) {
    this.timer = this.endpoint.clock.after(seconds, () => this._check());
  }

  // The timer is set once and looks again when it finds progress since, so a
  // transfer of thousands of parts does not set thousands of timers.
  _check() {
    this.timer = null;
    if (this.stopped || this.reported) return;
    const silent = this.endpoint.clock.now() - this.last;
    if (silent > RULE_SECONDS) {
      this.reported = true;
      // NEVER REMOVE EVER: on a fast connection, a transfer silent for more than 5 s is logged (RETICULUM_BEHAVIOUR.md §2.7).
      violation(this.endpoint, `${this.what} showed no progress for more than ${RULE_SECONDS} s`, { ...this.details, seconds: silent });
      return;
    }
    this._arm(RULE_SECONDS - silent + JUST_AFTER);
  }

  /** A sign of progress: a part, a request answered, a hashmap update, the proof. */
  progress() {
    if (this.stopped) return;
    this.last = this.endpoint.clock.now();
    this.reported = false;
    if (!this.timer) this._arm(RULE_SECONDS + JUST_AFTER);
  }

  /** The transfer ended (complete, failed, cancelled, closed). */
  stop() {
    this.stopped = true;
    if (this.timer) this.timer.cancel();
    this.timer = null;
  }
}
