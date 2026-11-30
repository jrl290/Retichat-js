// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The one Buffer the app's modules use: buffer@6.0.3 (MIT, Feross
// Aboukhadijeh) on the page and in the session's shared worker, Node's own
// under Node (the tests).
//
// The bare name "buffer" resolves through the page's import map, and under
// Node to its own module. A shared worker has no import map
// (LXMF_BEHAVIOUR.md §11.1), so there the same file is imported by its full
// URL. Every module that uses Buffer imports it from here, app.js first of
// all, so none of them is evaluated before it is set, whatever the import
// order; the global is set too, for code that reads it there.

async function load() {
  if (globalThis.Buffer) return globalThis.Buffer;
  try {
    return (await import('buffer')).Buffer;
  } catch (error) {
    return (await import('https://esm.sh/buffer@6.0.3')).Buffer;
  }
}

const loaded = await load();
if (!globalThis.Buffer) globalThis.Buffer = loaded;

export const Buffer = loaded;
