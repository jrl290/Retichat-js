// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Where the session runs, and its storage, at startup (LXMF_BEHAVIOUR.md
// §11.1, §11.2).
//
// A tab: the stored keys are checked first, where they are kept now (the
// session's storage once the move was made, the page's localStorage until
// then); one that does not open stops everything, nothing written. Then the
// move, once. Then the session: the site's shared worker, which this tab is
// a window onto, its storage a copy the worker keeps current; or, in a
// browser without shared workers, this tab itself, as the storage's one
// writer (and, where IndexedDB cannot be opened either, on the page's
// localStorage, as before the move).
//
// The worker: its storage, read from IndexedDB; and the meeting of two
// versions. One session runs at a time (a Web Lock), and when workers of two
// versions meet, the one whose version the site no longer serves stops, and
// tells its tabs to reload. Nothing here waits on a timer.

import { KvStore, MOVED_KEY, SESSION_DB_NAME, indexedDbKvBackend, moveFromLocalStorage } from './kv_store.js';
import { SessionView } from './session_link.js';

/** True in the session's shared worker. */
export const IN_SESSION_WORKER =
  typeof globalThis.SharedWorkerGlobalScope !== 'undefined' && globalThis instanceof globalThis.SharedWorkerGlobalScope;

const never = () => new Promise(() => {});

/**
 * A tab's start. `version`: this tab's (lib/session_version.js).
 * `workerUrl`: the shared worker's script, its version in the URL. `gate(
 * storage)`: `{ title, why }` for a stored key that does not open, else
 * null. Gives `{ mode, storage, view, worker }`: mode 'view' (the shared
 * worker runs the session), 'writer' (this tab runs it), 'page' (this tab,
 * on the page's localStorage), or 'not-opened' with `failed` (nothing was
 * written; the caller shows why).
 */
export async function startTabSession({ version, workerUrl, gate, log = console }) {
  const page = globalThis.localStorage;
  // Opening IndexedDB makes the session's database where there is none yet.
  // So where there is none (or the browser cannot say), the keys are checked
  // first where they are then, in the page's localStorage, and one that does
  // not open stops everything with nothing made or written (§11.2).
  if ((await sessionDatabaseKnown()) !== true && page) {
    const failed = await gate(page);
    if (failed) return { mode: 'not-opened', failed };
  }
  let backend = null;
  let held = null;
  try {
    backend = indexedDbKvBackend();
    held = new Map(await backend.loadAll());
  } catch (error) {
    // No IndexedDB here (a private window that refuses it, say): the page's
    // localStorage, as before the move, and no shared worker, which could
    // not reach it.
    log.warn?.(`[session] IndexedDB cannot be opened (${error?.message ?? error}): the session runs in this tab, on its localStorage`);
    const failed = await gate(page);
    if (failed) return { mode: 'not-opened', failed };
    return { mode: 'page', storage: page };
  }
  const moved = held.has(MOVED_KEY);
  const source = moved ? new KvStore({ writable: false }).fill([...held]) : page;
  const failed = await gate(source);
  if (failed) return { mode: 'not-opened', failed };
  if (!moved && page) {
    const copied = await moveFromLocalStorage(backend, page);
    if (copied !== null) log.log?.(`[session] The client's storage moved from localStorage to IndexedDB: ${copied} key(s) copied; localStorage is left as it was`);
  }
  if (typeof globalThis.SharedWorker === 'function') {
    const joined = await joinSharedWorker({ version, workerUrl, log });
    if (joined) {
      await backend.close?.();
      return { mode: 'view', ...joined };
    }
  }
  const storage = await new KvStore({ backend, log: (level, line) => log[level]?.(`[session] ${line}`) }).load();
  return { mode: 'writer', storage };
}

// Whether the session's database is there: true, false, or null where the
// browser cannot say (no indexedDB.databases()).
async function sessionDatabaseKnown() {
  try {
    if (typeof globalThis.indexedDB?.databases !== 'function') return null;
    return (await globalThis.indexedDB.databases()).some((db) => db.name === SESSION_DB_NAME);
  } catch {
    return null;
  }
}

// The site's shared worker, with the same options from every tab (§11.1:
// a later tab with others may fail to reach it): `{ storage, view, worker
// }` once it answers; a reload when it is of another version; null when it
// cannot run (the tab then runs the session itself).
async function joinSharedWorker({ version, workerUrl, log }) {
  let worker;
  try {
    // The version in its name: a tab joins only a worker of its own version
    // (the browser tells shared workers apart by script and name).
    worker = new SharedWorker(workerUrl, { type: 'module', name: `retichat-session ${version}`, extendedLifetime: true });
  } catch (error) {
    log.warn?.(`[session] The shared worker cannot be made here (${error?.message ?? error}): the session runs in this tab`);
    return null;
  }
  // The worker's own lines, in this tab's console (session_worker.js).
  if (typeof BroadcastChannel === 'function') {
    new BroadcastChannel('retichat-session-log').onmessage = ({ data }) => (log[data?.level] ?? log.log)?.(`[worker] ${data?.text}`);
  }
  const view = new SessionView({ port: worker.port, version, log: (level, line) => log[level]?.(`[session] ${line}`) });
  const failedToStart = new Promise((resolve) => {
    worker.addEventListener('error', (event) => {
      log.error?.(`[session] The shared worker did not start (${event?.message ?? 'its script failed'}): the session runs in this tab`);
      resolve({ error: true });
    });
  });
  const started = await Promise.race([view.start(), failedToStart]);
  if (started.error) return null;
  if (started.failed) {
    log.error?.(`[session] The session could not start in the shared worker (${started.failed.why}): it runs in this tab`);
    return null;
  }
  if (started.reload) {
    log.log?.(`[session] The session runs another version (${started.reload.version}): this tab reloads`);
    location.reload();
    await never();
  }
  const storage = new KvStore({ writable: false, onLocalWrite: (changes) => view.write(changes) }).fill(started.kv);
  view.on('kv', (changes) => storage.apply(changes));
  return { storage, view, worker };
}

/** The worker's storage: everything kept in IndexedDB, it the one writer. */
export async function openWorkerStorage({ log = console } = {}) {
  return new KvStore({ backend: indexedDbKvBackend(), log: (level, line) => log[level]?.(`[session] ${line}`) }).load();
}

/** The version the site serves now: what `versionUrl` (lib/session_version.js) says. */
export async function servedVersion(versionUrl) {
  const response = await fetch(versionUrl, { cache: 'no-store' });
  if (!response.ok) throw new Error(`${versionUrl} answered ${response.status}`);
  const found = /SESSION_VERSION\s*=\s*'([^']*)'/.exec(await response.text());
  if (!found) throw new Error(`${versionUrl} names no version`);
  return found[1];
}

/**
 * One session at a time, across versions (§11.1). Hold the lock
 * 'retichat-session' (a Web Lock) while the session runs. When a worker of
 * another version is heard (a BroadcastChannel), whichever of them the site
 * no longer serves steps down: `onStepDown(served)` stops its session and
 * tells its tabs to reload; its lock is then let go, or its wait for it
 * given up. Gives `{ acquired, release }`.
 */
export function sessionLock({ version, versionUrl, onStepDown, log = console }) {
  const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('retichat-session') : null;
  const abort = new AbortController();
  let letGo = null;
  let steppedDown = false;
  const stepDown = (served) => {
    if (steppedDown) return;
    steppedDown = true;
    abort.abort();
    onStepDown(served);
    letGo?.();
    channel?.close();
  };
  if (channel) {
    channel.onmessage = async ({ data }) => {
      if (!data || data.version === version || steppedDown) return;
      // A newcomer hears of this one too.
      if (data.hello) channel.postMessage({ here: true, version });
      let served;
      try {
        served = await servedVersion(versionUrl);
      } catch (error) {
        log.warn?.(`[session] Another version (${data.version}) is open, and the site's own could not be read (${error?.message ?? error}): this one goes on`);
        return;
      }
      if (served !== version) stepDown(served);
    };
    channel.postMessage({ hello: true, version });
  }
  let resolveAcquired;
  let rejectAcquired;
  const acquired = new Promise((resolve, reject) => {
    resolveAcquired = resolve;
    rejectAcquired = reject;
  });
  const locks = globalThis.navigator?.locks;
  if (locks) {
    // Held from when its callback runs until letGo; given up, while still
    // waited for, by the abort of a step down.
    locks
      .request('retichat-session', { signal: abort.signal }, () => {
        resolveAcquired();
        return new Promise((release) => {
          letGo = release;
        });
      })
      .catch((error) => rejectAcquired(steppedDown ? Object.assign(new Error('another version runs the session'), { code: 'stepped-down' }) : error));
  } else {
    // No Web Locks here: the versions meet only through the channel.
    resolveAcquired();
  }
  return {
    acquired,
    release: () => {
      letGo?.();
      channel?.close();
    },
    stepDown,
  };
}
