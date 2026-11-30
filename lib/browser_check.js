// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Before anything else: whether this browser can run Retichat Web, and the
// plain page that says so when it cannot (James, 2026-11-30). Retichat's
// identities and links use WebCrypto's Ed25519 and X25519, which older
// browsers lack: older Safari (so every browser on an older iPhone or iPad,
// which all use Safari's engine), Firefox and Chrome. Such a browser gets
// that page in place of the app. Nothing reads or writes storage before the
// check, and nothing writes after it: never the welcome screen, whose Create
// and Import would write over a key stored here. The page can show the
// stored private key, as Settings does, so an identity on a device that
// cannot update can be moved to another.
//
// index.html loads this module on its own, before app.js, so the page still
// shows where the rest of the code is too new for the browser to load; for
// the same reason it imports nothing and keeps to older JavaScript. app.js
// imports it too and waits for `browserReady` before its own code runs,
// forever when the browser cannot run it. app.js also shows this module's
// page when a key stored here does not open (IdMgr.load, DistroManager.init).

const IDENTITY_KEY = 'retichat_identity_private_key';
const NOT_SECURE = 'a secure page';

/** What this browser lacks of what Retichat needs, by name; [] when nothing. */
export async function missingCryptography() {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) return [globalThis.isSecureContext === false ? NOT_SECURE : 'WebCrypto'];
  const missing = [];
  try {
    await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  } catch (error) {
    missing.push('Ed25519');
  }
  try {
    await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  } catch (error) {
    missing.push('X25519');
  }
  return missing;
}

// What is stored here for the identity's private key, as it is stored, or
// null when nothing is. Only read.
function storedIdentity() {
  let raw = null;
  try {
    raw = localStorage.getItem(IDENTITY_KEY);
  } catch (error) {
    return null;
  }
  if (raw === null) return null;
  let value;
  try {
    value = JSON.parse(raw);
  } catch (error) {
    return raw;
  }
  if (value === null) return null;
  return typeof value === 'string' ? value : raw;
}

// The private key stored here when it is one (the 128 hex characters
// Settings shows), else null: only a key is offered to be shown.
function storedKey() {
  const stored = storedIdentity();
  return stored !== null && /^[0-9a-f]{128}$/i.test(stored) ? stored : null;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/**
 * Puts a plain page in place of the app: `title`, its `lines`, and `why` (a
 * line of detail) when given; and, when a private key is stored here (128
 * hex characters, not something else stored in its place), a button that
 * shows it, with Settings' warnings and a copy button. Reads the stored
 * key, writes nothing.
 */
export function showCannotOpen({ title, lines = [], why = null }) {
  const root = document.getElementById('app') || document.body;
  while (root.firstChild) root.removeChild(root.firstChild);
  // Centred, as the welcome screen is (App.render).
  root.style.justifyContent = 'center';
  root.style.alignItems = 'center';
  const card = el('div', 'onboarding cannot-open');
  card.appendChild(el('h1', '', title));
  for (const line of lines) card.appendChild(el('p', 'subtitle', line));
  if (why) card.appendChild(el('p', 'cannot-open-why', why));
  const key = storedKey();
  if (key) {
    const button = el('button', 'btn btn-secondary btn-block', '🔑 Show my private key');
    button.type = 'button';
    const shown = el('div', 'cannot-open-key');
    button.addEventListener('click', () => {
      if (shown.firstChild) {
        while (shown.firstChild) shown.removeChild(shown.firstChild);
        button.textContent = '🔑 Show my private key';
        return;
      }
      button.textContent = '🙈 Hide private key';
      shown.appendChild(el('div', 'secret-warning', '⚠️ Anyone holding this key is this device. Store it somewhere safe; never share it.'));
      shown.appendChild(el('div', 'secret-warning', 'A restored key opens new messages. Messages sent to you before you restore it may not open.'));
      shown.appendChild(el('div', 'secret-value', key));
      if (navigator.clipboard && navigator.clipboard.writeText) {
        const copy = el('button', 'btn btn-secondary btn-sm', '⧉ Copy private key');
        copy.type = 'button';
        copy.addEventListener('click', () => {
          navigator.clipboard.writeText(key).catch(() => {});
        });
        shown.appendChild(copy);
      }
    });
    card.appendChild(button);
    card.appendChild(shown);
  }
  root.appendChild(card);
}

/**
 * The page for a key stored here that does not open (app.js: the device's
 * identity, or the Distro's), which is left as it is: it says so, and why.
 */
export function showNotOpened({ title, why }) {
  showCannotOpen({
    title,
    lines: ["Retichat found it on this device but couldn't open it, so it changed nothing.", 'Your identity and messages stay on this device.'],
    why: `Why: ${why}.`,
  });
}

// The page for a browser that lacks `missing`, in plain words.
function tooOld(missing) {
  const kept = storedIdentity() !== null;
  const update = 'Open this page in an up-to-date browser. On an iPhone or iPad every browser uses the same engine, so that means updating iOS.';
  if (missing.indexOf(NOT_SECURE) >= 0) {
    return {
      title: 'Retichat needs a secure page',
      lines: ['Open this page at its https:// address.'].concat(kept ? ['Your identity and messages stay on this device, untouched.'] : []),
      why: 'The browser keeps its cryptography from pages that are not served securely.',
    };
  }
  return {
    title: 'This browser is too old for Retichat',
    lines: kept
      ? ['Your identity and messages stay on this device, untouched.', update, "If this device can't be updated, you can move your identity to another device: show your private key below, and import it there."]
      : [update],
    why: `This browser's cryptography lacks ${missing.join(' and ')}, which Retichat needs.`,
  };
}

/**
 * Settles true when this browser can run Retichat Web; otherwise it has put
 * the page that says why in place of the app, and settles false. Checked
 * once, when this module loads, before anything reads storage.
 */
export const browserReady = missingCryptography().then(
  (missing) => {
    if (!missing.length) return true;
    // The session's shared worker has no page to show it on: its tabs do.
    if (typeof document !== 'undefined') showCannotOpen(tooOld(missing));
    return false;
  },
  (error) => {
    if (typeof document !== 'undefined') showCannotOpen(tooOld([`WebCrypto (${(error && error.message) || error})`]));
    return false;
  },
);
