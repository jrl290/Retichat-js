// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Opening a private key kept in storage, the device's identity (IdMgr in
// app.js) or the Distro's (lib/distro.js), and the rule for it (James,
// 2026-11-30): a load failure never erases or replaces a stored key. This
// writes nothing whatever happens; its caller keeps why, and the app says
// it could not open the key in place of the welcome screen, whose Create and
// Import would write over it (lib/browser_check.js showCannotOpen).

import { fromHex } from './reticulum/bytes.js';
import { Identity } from './reticulum/identity.js';

/**
 * Opens `text`, what is stored for an identity's private key (64 bytes, as
 * 128 hex characters; null when nothing is stored). Gives `{ identity }`,
 * `{ none: true }`, or `{ why }` when something is stored that does not
 * open: not such a key, or one the browser cannot load.
 */
export async function openStoredKey(text) {
  if (text === null || text === undefined) return { none: true };
  try {
    if (typeof text !== 'string' || !/^[0-9a-f]{128}$/i.test(text)) {
      throw new Error('what is stored is not a private key of 128 hex characters');
    }
    return { identity: await Identity.fromPrivateKey(fromHex(text.toLowerCase())) };
  } catch (error) {
    return { why: (error && error.message) || String(error) };
  }
}
