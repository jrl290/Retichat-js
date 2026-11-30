// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The link between the session and its tabs (LXMF_BEHAVIOUR.md §11.1): one
// shared worker runs the session; each open tab is a window onto it, over
// the port the worker gives it. Everything between them goes over that one
// port, so it arrives in the order it was sent: the storage's changes, the
// session's state and events, and the answers to the tab's calls.
//
// Tab to worker: hello (its version), call (a session method, answered),
// run (a store method the tab made, run again on the session's own data),
// write (the tab's own storage writes), page (the page's events: visible,
// online, offline), bye (the tab is going).
//
// Worker to tab: ready (the storage, the state), kv (storage changes),
// state (the session's state the tab reads as it draws), event (one of the
// session's events), reply (to a call), ui (something only a tab can show),
// reload (a tab of another version, a reset), stopped (the session stopped),
// failed (the session could not start in the worker).
//
// Nothing here waits on a timer: a call is answered when the session has
// done it, or fails when its tab or its worker goes.

/** The worker's side: every tab's port. */
export class SessionHost {
  /**
   * `version`: the session's. `storage`: the writer (lib/kv_store.js).
   * `state()`: what tabs mirror. `call(path, args, tab)` and `run(path,
   * args, tab)`: the session doing a tab's call or store method.
   * `onPage(event, tab)`, `onTabs(count)`: the tabs' events, and how many
   * are open. `log(level, line)`.
   */
  constructor({ version, storage, state = () => ({}), call, run, onPage = () => {}, onTabs = () => {}, log = () => {} }) {
    this.version = version;
    this.storage = storage;
    this._state = state;
    this._call = call;
    this._run = run;
    this._onPage = onPage;
    this._onTabs = onTabs;
    this.log = log;
    this.tabs = new Set();
    this._pending = null; // storage changes not yet sent
    storage.onChange((changes) => {
      if (!this._pending) {
        this._pending = [];
        queueMicrotask(() => this._sendChanges());
      }
      this._pending.push(...changes);
    });
  }

  /** A tab's port (the shared worker's connect event). */
  connect(port) {
    const tab = { port, version: null, ready: false };
    port.onmessage = ({ data }) => this._message(tab, data);
    port.onmessageerror = () => this.log('warn', 'a message from a tab could not be read');
    port.start?.();
    return tab;
  }

  /** To every ready tab. */
  send(message) {
    for (const tab of this.tabs) if (tab.ready) this._post(tab, message);
  }

  /** One of the session's events, with the state as it is now. */
  event(name, args = []) {
    this._sendChanges();
    this.send({ state: this._state() });
    this.send({ event: name, args });
  }

  /** The state again, after a change no event tells. */
  stateChanged() {
    this._sendChanges();
    this.send({ state: this._state() });
  }

  /** Something only a tab can show (a dialog), to the tabs. */
  ui(name, args = []) {
    this.send({ ui: name, args });
  }

  _message(tab, data) {
    if (!data || typeof data !== 'object') return;
    if (data.hello) {
      tab.version = data.hello.version;
      if (tab.version !== this.version) {
        this._post(tab, { reload: { reason: 'version', version: this.version } });
        return;
      }
      this._sendChanges();
      tab.ready = true;
      this.tabs.add(tab);
      this._post(tab, { ready: { version: this.version, kv: this.storage.entries(), state: this._state() } });
      this._onTabs(this.tabs.size);
      return;
    }
    if (!tab.ready) return;
    if (data.call !== undefined) {
      Promise.resolve()
        .then(() => this._call(data.path, data.args ?? [], tab))
        .then(
          (value) => {
            // What the call wrote reaches the tabs before its answer.
            this._sendChanges();
            this._post(tab, { reply: data.call, value: cloneable(value) });
          },
          (error) => {
            this._sendChanges();
            this._post(tab, { reply: data.call, error: { message: error?.message ?? String(error), code: error?.code ?? null } });
          },
        );
      return;
    }
    if (data.run) {
      try {
        this._run(data.run.path, data.run.args ?? [], tab);
      } catch (error) {
        this.log('error', `a tab's ${data.run.path} could not run in the session: ${error?.message ?? error}`);
      }
      return;
    }
    if (data.write) {
      for (const [key, value] of data.write) {
        if (value === null) this.storage.removeItem(key);
        else this.storage.setItem(key, value);
      }
      return;
    }
    if (data.page) {
      this._onPage(data.page, tab);
      return;
    }
    if (data.bye) {
      this.tabs.delete(tab);
      this._onTabs(this.tabs.size, tab);
    }
  }

  _sendChanges() {
    const changes = this._pending;
    this._pending = null;
    if (changes?.length) this.send({ kv: changes });
  }

  _post(tab, message) {
    try {
      tab.port.postMessage(message);
    } catch (error) {
      // Something in it the port cannot carry (a function, say): said, and
      // the message sent without it, so no tab is left waiting for it.
      this.log('error', `a ${Object.keys(message)[0]} message to a tab could not be sent as it was (${error?.name ?? 'Error'}: ${String(error?.message ?? error).slice(0, 160)}); it is sent without what could not be copied`);
      try {
        tab.port.postMessage(cloneable(message));
      } catch (again) {
        this.log('error', `a ${Object.keys(message)[0]} message to a tab could not be sent: ${again?.message ?? again}`);
      }
    }
  }
}

// What a call gives back, as the port can carry it: functions and the like
// are left out (a structured clone would refuse them).
function cloneable(value) {
  if (value === undefined || value === null) return value ?? null;
  if (typeof value === 'function') return null;
  try {
    structuredClone(value);
    return value;
  } catch {
    return JSON.parse(JSON.stringify(value, (key, v) => (typeof v === 'function' ? undefined : v)) ?? 'null');
  }
}

/** A tab's side: its port to the session. */
export class SessionView {
  constructor({ port, version, log = () => {} }) {
    this.port = port;
    this.version = version;
    this.log = log;
    this.state = {};
    this._calls = new Map();
    this._ids = 0;
    this._listeners = new Map(); // kind -> [fn]
    this._ready = null;
  }

  /** Says hello; settles with `{ kv, state }` once the session answers, `{ reload }` when it is of another version, or `{ failed }` when it could not start. */
  start() {
    this._ready = new Promise((resolve) => {
      this._resolveReady = resolve;
    });
    this.port.onmessage = ({ data }) => this._message(data);
    this.port.start?.();
    this.port.postMessage({ hello: { version: this.version } });
    return this._ready;
  }

  /** A session method: settles with what it gives, or rejects with its error. */
  call(path, args = []) {
    const id = ++this._ids;
    return new Promise((resolve, reject) => {
      this._calls.set(id, { resolve, reject, path });
      this.port.postMessage({ call: id, path, args });
    });
  }

  /** A store method this tab made, for the session to run on its own data. */
  run(path, args = []) {
    this.port.postMessage({ run: { path, args } });
  }

  /** This tab's own storage writes. */
  write(changes) {
    this.port.postMessage({ write: changes });
  }

  /** One of the page's events. */
  page(event) {
    this.port.postMessage({ page: event });
  }

  /** The tab is going. */
  bye() {
    try {
      this.port.postMessage({ bye: true });
    } catch {}
  }

  /** `fn` for each message of `kind`: kv, state, event, ui, reload, stopped, failed. */
  on(kind, fn) {
    if (!this._listeners.has(kind)) this._listeners.set(kind, []);
    this._listeners.get(kind).push(fn);
  }

  /** The session has gone (its worker stopped): every call still waiting fails. */
  lost(why) {
    for (const [, c] of this._calls) c.reject(Object.assign(new Error(`the session stopped before ${c.path} was answered: ${why}`), { code: 'stopped' }));
    this._calls.clear();
  }

  _emit(kind, value) {
    for (const fn of this._listeners.get(kind) ?? []) {
      try {
        fn(value);
      } catch (error) {
        this.log('error', `a ${kind} from the session could not be taken: ${error?.message ?? error}`);
      }
    }
  }

  _message(data) {
    if (!data || typeof data !== 'object') return;
    if (data.ready) {
      this.state = data.ready.state ?? {};
      this._resolveReady({ kv: data.ready.kv, state: this.state });
      return;
    }
    if (data.failed) {
      // The session could not start in the worker: this tab runs it itself.
      this._resolveReady?.({ failed: data.failed });
      this.lost(data.failed.why ?? 'the session did not start');
      return this._emit('failed', data.failed);
    }
    if (data.reload) {
      this._resolveReady?.({ reload: data.reload });
      this._emit('reload', data.reload);
      return;
    }
    if (data.kv) return this._emit('kv', data.kv);
    if (data.state) {
      this.state = data.state;
      return this._emit('state', data.state);
    }
    if (data.event) return this._emit('event', { name: data.event, args: data.args ?? [] });
    if (data.reply !== undefined) {
      const c = this._calls.get(data.reply);
      if (!c) return;
      this._calls.delete(data.reply);
      if (data.error) c.reject(Object.assign(new Error(data.error.message), { code: data.error.code }));
      else c.resolve(data.value);
      return;
    }
    if (data.ui) return this._emit('ui', { name: data.ui, args: data.args ?? [] });
    if (data.stopped) {
      this.lost(data.stopped.reason ?? 'stopped');
      return this._emit('stopped', data.stopped);
    }
  }
}
