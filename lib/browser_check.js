// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// Before anything else: whether this browser can run Retichat Web, and the
// plain pages that say why when it cannot (LXMF_BEHAVIOUR.md §11.2). Nothing
// reads or writes storage before the check, and nothing does after it when
// it fails: never the welcome screen, whose Create and Import would write
// over a key stored here.
//
// - The curves first. Where the browser's WebCrypto lacks X25519 or Ed25519,
//   lib/reticulum takes the missing curve from a small library served from
//   this site, @noble/curves (lib/reticulum/vendor/), loaded only then
//   (lib/reticulum curves()). If it cannot be loaded, a plain page says so,
//   and reads and writes nothing.
// - Too old to run. A browser that cannot run the web client at all gets
//   lib/too_old.js's page, with "Show my private key": one without
//   WebCrypto here (lib/too_old.js itself shows it for one without modules,
//   or one that cannot read the app's code).
//
// index.html loads this module on its own, before app.js; app.js imports it
// too and waits for `browserReady` before its own code runs, forever when the
// browser cannot run it. It keeps to older JavaScript and imports nothing
// up front, so it runs in any browser with modules; lib/reticulum's crypto
// is imported only for the check. In the session's shared worker it decides
// the same, and the tabs show the page. app.js also shows this module's page
// when a key stored here does not open (showNotOpened).

/**
 * What stops this browser from running Retichat Web, or null when nothing
 * does: `{ notSecure }` or `{ tooOld }` for a browser that cannot run it at
 * all, `{ notLoaded }` when WebCrypto lacks a curve and the library for it
 * cannot be loaded (with `code: true` when the code that loads it cannot
 * be), each with why. Loads
 * the library where it is needed; reads and writes no storage.
 */
export async function whatStops() {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) {
    if (globalThis.isSecureContext === false) return { notSecure: 'The browser keeps its cryptography from pages that are not served securely.' };
    return { tooOld: 'This browser has no WebCrypto, the cryptography Retichat is built on.' };
  }
  let crypto;
  try {
    crypto = await import('./reticulum/crypto.js');
  } catch (error) {
    if (error && error.name === 'SyntaxError') return { tooOld: "This browser can't read Retichat's code (" + messageOf(error) + ').' };
    return { notLoaded: messageOf(error), code: true };
  }
  let sources;
  try {
    sources = await crypto.curves();
  } catch (error) {
    if (error && error.cause && error.cause.name === 'SyntaxError') return { tooOld: "This browser can't read the library Retichat needs for its cryptography (" + messageOf(error.cause) + ').' };
    return { notLoaded: messageOf(error) };
  }
  const fromLibrary = ['X25519', 'Ed25519'].filter((curve) => sources[curve.toLowerCase()] === 'library');
  if (fromLibrary.length) console.info("[retichat] this browser's WebCrypto lacks " + fromLibrary.join(' and ') + ': they come from the small library served with Retichat (@noble/curves, lib/reticulum/vendor/)');
  return null;
}

function messageOf(error) {
  return (error && error.message) || String(error);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/**
 * Puts a plain page in place of the app: `title`, its `lines`, and `why` (a
 * line of detail) when given; and, when `key` is given (the private key
 * stored here, 128 hex characters, which the caller read), a button that
 * shows it, with Settings' warnings and a copy button. Reads and writes
 * nothing itself.
 */
export function showCannotOpen({ title, lines = [], why = null, key = null }) {
  const root = document.getElementById('app') || document.body;
  while (root.firstChild) root.removeChild(root.firstChild);
  // Centred, as the welcome screen is (App.render).
  root.style.justifyContent = 'center';
  root.style.alignItems = 'center';
  const card = el('div', 'onboarding cannot-open');
  card.appendChild(el('h1', '', title));
  for (const line of lines) card.appendChild(el('p', 'subtitle', line));
  if (why) card.appendChild(el('p', 'cannot-open-why', why));
  if (typeof key === 'string' && /^[0-9a-f]{128}$/i.test(key)) {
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
 * `key` is the identity's stored private key, when it is one, to offer.
 */
export function showNotOpened({ title, why, key = null }) {
  showCannotOpen({
    title,
    lines: ["Retichat found it on this device but couldn't open it, so it changed nothing.", 'Your identity and messages stay on this device.'],
    why: `Why: ${why}.`,
    key,
  });
}

// The page for what stops this browser, in plain words.
function showStop(stop) {
  if (stop.notLoaded) {
    showCannotOpen({
      title: "Retichat couldn't load a part it needs",
      lines: [
        stop.code
          ? "Retichat couldn't load its own code from this site."
          : "This browser's cryptography lacks X25519 or Ed25519, so Retichat loads a small library for them from this site, and it couldn't.",
        'Nothing stored on this device was read or changed. Reload the page to try again.',
      ],
      why: `Why: ${stop.notLoaded}`,
    });
    return;
  }
  const page = globalThis.RetichatTooOld;
  if (page && page.show) page.show({ secure: !!stop.notSecure, why: stop.notSecure || stop.tooOld });
  else showCannotOpen({ title: 'This browser is too old for Retichat', lines: ['Your identity and messages stay on this device, untouched.'], why: stop.tooOld || stop.notSecure });
}

/**
 * Settles true when this browser can run Retichat Web (the curve library
 * loaded where it is needed); otherwise it has put the page that says why
 * in place of the app, and settles false. Checked once, when this module
 * loads, before anything reads storage.
 */
export const browserReady = whatStops().then(
  (stop) => {
    if (!stop) return true;
    // The session's shared worker has no page to show it on: its tabs do.
    if (typeof document !== 'undefined') showStop(stop);
    return false;
  },
  (error) => {
    if (typeof document !== 'undefined') showStop({ notLoaded: messageOf(error) });
    return false;
  },
);
