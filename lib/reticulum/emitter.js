// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// A small event emitter. Listeners are called in the order they were added;
// one that throws is reported to `onListenerError` and does not stop the
// others. The library never waits on a listener.

export class Emitter {
  constructor() {
    this._listeners = new Map();
  }

  /** Calls `fn` for each `name` event; gives a function that removes it. */
  on(name, fn) {
    if (!this._listeners.has(name)) this._listeners.set(name, []);
    this._listeners.get(name).push(fn);
    return () => this.off(name, fn);
  }

  /** Calls `fn` for the next `name` event only. */
  once(name, fn) {
    const off = this.on(name, (...args) => {
      off();
      fn(...args);
    });
    return off;
  }

  off(name, fn) {
    const list = this._listeners.get(name);
    if (!list) return;
    const i = list.indexOf(fn);
    if (i >= 0) list.splice(i, 1);
  }

  emit(name, ...args) {
    const list = this._listeners.get(name);
    if (!list || list.length === 0) return false;
    for (const fn of [...list]) {
      try {
        fn(...args);
      } catch (error) {
        this.onListenerError(name, error);
      }
    }
    return true;
  }

  onListenerError(name, error) {
    console.error(`a listener for "${name}" threw`, error);
  }
}
