// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The session's shared worker (LXMF_BEHAVIOUR.md §11.1): one for the site,
// shared by every open tab. It runs app.js as the session: the Reticulum
// stack, the session with the PHP node, LXMF, the sends and the stamps; the
// tabs are windows onto it (lib/session_link.js). Every tab makes it with
// the same options (lib/session_boot.js), its version in its name. It sits
// in lib/, which the deploy ships whole (deploy.sh's PAYLOAD).

import { takePorts } from './session_ports.js';

// Taken at once, before anything else loads (lib/session_ports.js).
void takePorts;

// What the session says, and what goes wrong in it, in its tabs' consoles
// too: a shared worker's own console is hard to find, and the session's
// lines were the page's before it moved here (lib/session_boot.js prints
// them).
const told = typeof BroadcastChannel === 'function' ? new BroadcastChannel('retichat-session-log') : null;
const say = (level, parts) => {
  try {
    told?.postMessage({ level, text: parts.map((p) => (p instanceof Error ? p.stack ?? p.message : typeof p === 'string' ? p : safeJson(p))).join(' ') });
  } catch {}
};
function safeJson(value) {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}
for (const level of ['log', 'info', 'warn', 'error']) {
  const write = console[level].bind(console);
  console[level] = (...parts) => {
    write(...parts);
    say(level, parts);
  };
}
addEventListener('error', (event) => say('error', [`uncaught: ${event.message} (${event.filename}:${event.lineno})`]));
addEventListener('unhandledrejection', (event) => say('error', ['unhandled rejection:', event.reason]));

try {
  await import('../app.js');
} catch (error) {
  // The session could not start here: every tab is told, and runs the
  // session itself (lib/session_boot.js), as where there are no shared
  // workers.
  console.error('[session] The session could not start in the shared worker:', error);
  const why = String(error?.message ?? error);
  takePorts((port) => {
    port.start?.();
    port.postMessage({ failed: { why } });
  });
}
