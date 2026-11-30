// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The tabs' ports, in the session's shared worker (LXMF_BEHAVIOUR.md §11.1).
// The worker is told of each tab by a connect event, from the moment it
// starts; the session takes the ports once it is ready (takePorts), and
// those that came before are kept until then. session_worker.js imports
// this first of all, so no tab is missed while the rest loads.

const waiting = [];
let take = null;

if (typeof globalThis.SharedWorkerGlobalScope !== 'undefined' && globalThis instanceof globalThis.SharedWorkerGlobalScope) {
  globalThis.onconnect = (event) => {
    for (const port of event.ports) {
      if (take) take(port);
      else waiting.push(port);
    }
  };
}

/** Every tab's port, those that came before too, to `fn`. */
export function takePorts(fn) {
  take = fn;
  for (const port of waiting.splice(0)) fn(port);
}
