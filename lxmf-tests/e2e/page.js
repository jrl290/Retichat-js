// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The browser's side of `run.js --browser`: the LXMF scenario in this page,
// with the stock peer reached through the harness that started it.

import { runScenarioOnce } from './scenario.js';

const logEl = document.getElementById('log');
const resultEl = document.getElementById('result');
const post = (path, body) => fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

function say(line) {
  logEl.textContent += line + '\n';
  post('/e2e/say', { line }).catch(() => {});
}

/** The peer's events, read from the harness in order and consumed here. */
class PagePeer {
  constructor() {
    this.events = [];
    this.read = 0;
    this.waiters = [];
    this._poll();
  }

  async _poll() {
    for (;;) {
      try {
        const fresh = await (await fetch(`/e2e/events?from=${this.read}`)).json();
        this.read += fresh.length;
        this.events.push(...fresh);
        this._wake();
      } catch {
        // the harness may be gone at the end
      }
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  _wake() {
    for (const w of [...this.waiters]) {
      const i = this.events.findIndex((e) => e.event === w.name && w.where(e));
      if (i >= 0) {
        const [event] = this.events.splice(i, 1);
        this.waiters.splice(this.waiters.indexOf(w), 1);
        clearTimeout(w.timer);
        w.resolve(event);
      }
    }
  }

  async command(obj) {
    await post('/e2e/command', obj);
  }

  next(name, { where = () => true, seconds = 60 } = {}) {
    return new Promise((resolve, reject) => {
      const w = { name, where, resolve };
      w.timer = setTimeout(() => {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        reject(new Error(`the peer said no "${name}" within ${seconds} s`));
      }, seconds * 1000);
      this.waiters.push(w);
      this._wake();
    });
  }
}

(async () => {
  say(`browser: ${navigator.userAgent}`);
  const { node } = await (await fetch('/e2e/config')).json();
  say(`PHP node: ${node}`);
  let outcome;
  try {
    outcome = await runScenarioOnce({ url: node, peer: new PagePeer(), say });
    const findings = outcome.results.filter((r) => r.finding).length;
    const passed = outcome.results.filter((r) => r.ok).length;
    resultEl.textContent = `PASSED: ${passed} of ${outcome.results.length - findings} checks; ${findings} finding(s); ${outcome.violations.length} "Too slow" line(s)`;
  } catch (error) {
    outcome = { error: error.message };
    resultEl.textContent = `FAILED: ${error.message}`;
  }
  await post('/e2e/result', outcome);
})();
