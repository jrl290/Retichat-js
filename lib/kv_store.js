// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The session's storage (LXMF_BEHAVIOUR.md §11.1): what the client used to
// keep in the page's localStorage, now held in memory and kept in IndexedDB,
// which a shared worker can reach (it has no localStorage). Its interface is
// localStorage's, synchronous reads and writes of strings, so the code that
// used localStorage is unchanged.
//
// One writer: the session, in the shared worker (or in the one tab that runs
// it where there are no shared workers). The writer's writes go to IndexedDB
// in the order they were made, behind. Each open tab holds a copy, kept
// current by the writer's changes (apply); a tab's own writes are sent to the
// writer (onLocalWrite) unless a store call that the writer runs itself
// makes them (quietly).

export class KvStore {
  /**
   * `backend`: where the writer keeps it (`{ loadAll(), write(batch) }`,
   * indexedDbKvBackend); none for a copy. `writable`: the writer, or a copy.
   * `onLocalWrite(changes)`: a copy hears each write made in it outside
   * `quietly`, to send it to the writer. `log(level, line)`: a write the
   * backend refused.
   */
  constructor({ backend = null, writable = true, onLocalWrite = null, log = () => {} } = {}) {
    this.backend = backend;
    this.writable = writable;
    this.onLocalWrite = onLocalWrite;
    this.log = log;
    this._items = new Map();
    this._listeners = [];
    this._batch = null; // the writes not yet handed to the backend
    this._writing = Promise.resolve();
    this._quiet = 0;
    this._writeCount = 0;
  }

  /** The writer: everything the backend holds, into memory. */
  async load() {
    if (!this.backend) return this;
    for (const [key, value] of await this.backend.loadAll()) this._items.set(key, value);
    return this;
  }

  /** A copy: everything the writer holds, into memory (`[key, value]`s). */
  fill(entries) {
    this._items = new Map(entries);
    return this;
  }

  /** Every `[key, value]`, for a copy to be filled from. */
  entries() {
    return [...this._items];
  }

  getItem(key) {
    const value = this._items.get(String(key));
    return value === undefined ? null : value;
  }

  setItem(key, value) {
    this._write([[String(key), String(value)]]);
  }

  removeItem(key) {
    if (!this._items.has(String(key))) return;
    this._write([[String(key), null]]);
  }

  /** Every key the client keeps (localStorage's key(i) and length too). */
  keys() {
    return [...this._items.keys()];
  }

  key(index) {
    return this.keys()[index] ?? null;
  }

  get length() {
    return this._items.size;
  }

  /** `fn(changes)` after each change: `[key, value]`s, value null for a removal. */
  onChange(fn) {
    this._listeners.push(fn);
    return () => {
      this._listeners = this._listeners.filter((f) => f !== fn);
    };
  }

  /** A copy: the writer's changes. */
  apply(changes) {
    for (const [key, value] of changes) {
      if (value === null) this._items.delete(key);
      else this._items.set(key, value);
    }
    for (const fn of this._listeners) fn(changes);
  }

  /** In a copy, the writes `fn` makes are not sent to the writer: it makes them itself. */
  quietly(fn) {
    const release = this.quiet();
    try {
      return fn();
    } finally {
      release();
    }
  }

  /** As quietly, from now until the release it gives is called. */
  quiet() {
    this._quiet++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this._quiet--;
    };
  }

  /** Every key removed (Reset all): in a copy, sent to the writer as removals. */
  clear() {
    const changes = this.keys().map((key) => [key, null]);
    if (changes.length) this._write(changes);
  }

  /** How many writes this store has taken: a store call that wrote anything is one the writer must run too. */
  get writes() {
    return this._writeCount;
  }

  /** Settles once every write so far is in the backend. */
  flushed() {
    this._flush();
    return this._writing;
  }

  _write(changes) {
    this._writeCount++;
    for (const [key, value] of changes) {
      if (value === null) this._items.delete(key);
      else this._items.set(key, value);
    }
    if (this.writable) {
      if (this.backend) {
        if (!this._batch) {
          this._batch = new Map();
          queueMicrotask(() => this._flush());
        }
        for (const [key, value] of changes) this._batch.set(key, value);
      }
    } else if (!this._quiet && this.onLocalWrite) {
      this.onLocalWrite(changes);
    }
    for (const fn of this._listeners) fn(changes);
  }

  _flush() {
    const batch = this._batch;
    if (!batch) return;
    this._batch = null;
    this._writing = this._writing.then(() =>
      this.backend.write([...batch]).catch((error) => {
        this.log('error', `storage refused ${batch.size} write(s): ${error?.message ?? error}`);
      }),
    );
  }
}

/** The session's IndexedDB database. */
export const SESSION_DB_NAME = 'retichat_session';
const DB_NAME = SESSION_DB_NAME;
const STORE = 'kv';

/** IndexedDB, as the writer's backend: one object store of strings, under the keys localStorage had. */
export function indexedDbKvBackend({ idb = globalThis.indexedDB, name = DB_NAME } = {}) {
  let opening = null;
  const open = () => {
    opening ??= new Promise((resolve, reject) => {
      const request = idb.open(name, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error('the session storage is held open by an older version of this page'));
    });
    return opening;
  };
  const done = (tx) =>
    new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error ?? new Error('the storage transaction was aborted'));
    });
  return {
    async loadAll() {
      const db = await open();
      const tx = db.transaction(STORE, 'readonly');
      const store = tx.objectStore(STORE);
      const [keys, values] = await Promise.all([
        new Promise((resolve, reject) => {
          const r = store.getAllKeys();
          r.onsuccess = () => resolve(r.result);
          r.onerror = () => reject(r.error);
        }),
        new Promise((resolve, reject) => {
          const r = store.getAll();
          r.onsuccess = () => resolve(r.result);
          r.onerror = () => reject(r.error);
        }),
      ]);
      await done(tx);
      return keys.map((key, i) => [key, values[i]]);
    },
    async write(batch) {
      const db = await open();
      const tx = db.transaction(STORE, 'readwrite');
      const store = tx.objectStore(STORE);
      for (const [key, value] of batch) {
        if (value === null) store.delete(key);
        else store.put(value, key);
      }
      await done(tx);
    },
    async close() {
      if (opening) (await opening).close();
      opening = null;
    },
  };
}

/** The key that says the move from localStorage was made, and when. */
export const MOVED_KEY = '\u0000moved_from_localStorage';

/**
 * The move (LXMF_BEHAVIOUR.md §11.1): once, every key the client kept in
 * the page's localStorage (`from`) into the session's storage (`backend`),
 * copied, so that an older client still opens the profile from
 * localStorage. Nothing in localStorage is removed or changed. Copied once:
 * what an older client writes after the move is not copied again (a
 * rollback, then going forward again, needs a merge first). Gives the
 * number of keys copied, or null when the move was made before.
 */
export async function moveFromLocalStorage(backend, from, { prefix = 'retichat_', now = () => new Date().toISOString() } = {}) {
  const held = new Map(await backend.loadAll());
  if (held.has(MOVED_KEY)) return null;
  const batch = [];
  for (let i = 0; i < from.length; i++) {
    const key = from.key(i);
    if (key === null || !key.startsWith(prefix) || held.has(key)) continue;
    const value = from.getItem(key);
    if (value !== null) batch.push([key, value]);
  }
  batch.push([MOVED_KEY, now()]);
  await backend.write(batch);
  return batch.length - 1;
}
