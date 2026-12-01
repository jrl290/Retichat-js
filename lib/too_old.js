// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The page for a browser that cannot run Retichat Web at all
// (LXMF_BEHAVIOUR.md §11.2, "Too old to run"): it says that the browser is
// too old, that the identity and the messages stay on this device, and to
// open the page in an up-to-date browser. Its "Show my private key" is the
// app's own export, with Settings' warnings: it reads the key only when
// pressed, and nothing on the page writes anything.
//
// A classic script in the oldest JavaScript, which index.html loads before
// the app's modules, so that it runs where they cannot:
// - a browser without JavaScript modules, which never runs them: the page;
// - a browser that cannot read the app's code (a SyntaxError in a module it
//   loads, before app.js has run): the page;
// - lib/browser_check.js shows it too, through RetichatTooOld.show(), for a
//   browser that has no WebCrypto.
// A browser whose WebCrypto lacks X25519 or Ed25519 is not too old: the app
// loads a small library for them (lib/browser_check.js).

(function () {
  'use strict';

  var IDENTITY_KEY = 'retichat_identity_private_key';
  // Where web-session keeps the session's storage (lib/kv_store.js).
  var SESSION_DB = 'retichat_session';
  var SESSION_STORE = 'kv';
  var KEY_PATTERN = /^[0-9a-f]{128}$/i;
  var shown = false;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  // The private key in what is stored under IDENTITY_KEY (JSON, or as it
  // is), when it is one: the 128 hex characters Settings shows.
  function keyIn(stored) {
    if (typeof stored !== 'string') return null;
    var value = stored;
    try {
      value = JSON.parse(stored);
    } catch (error) {
      value = stored;
    }
    return typeof value === 'string' && KEY_PATTERN.test(value) ? value : null;
  }

  // The key in the page's localStorage, where clients before web-session
  // keep it. Only read.
  function localKey() {
    try {
      return keyIn(window.localStorage.getItem(IDENTITY_KEY));
    } catch (error) {
      return null;
    }
  }

  // The key in the session's IndexedDB storage, where web-session keeps it,
  // to `done(key or null)`. Only read: a database that is not there is not
  // made (its creation is aborted at once), and nothing is written.
  function sessionKey(done) {
    var finished = false;
    function finish(key) {
      if (finished) return;
      finished = true;
      done(key);
    }
    var request;
    try {
      request = window.indexedDB.open(SESSION_DB);
    } catch (error) {
      finish(null);
      return;
    }
    request.onupgradeneeded = function () {
      // No such database: leave none behind.
      try {
        request.transaction.abort();
      } catch (error) {
        // Nothing to abort.
      }
      finish(null);
    };
    request.onerror = function (event) {
      if (event && event.preventDefault) event.preventDefault();
      finish(null);
    };
    request.onblocked = function () {
      finish(null);
    };
    request.onsuccess = function () {
      var db = request.result;
      try {
        if (!db.objectStoreNames.contains(SESSION_STORE)) {
          db.close();
          finish(null);
          return;
        }
        var get = db.transaction(SESSION_STORE, 'readonly').objectStore(SESSION_STORE).get(IDENTITY_KEY);
        get.onsuccess = function () {
          db.close();
          finish(keyIn(get.result));
        };
        get.onerror = function () {
          db.close();
          finish(null);
        };
      } catch (error) {
        db.close();
        finish(null);
      }
    };
  }

  // The stored private key, to `done(key or null)`: the session's storage
  // first, which is what web-session uses once it has it, then localStorage.
  function storedKey(done) {
    if (!window.indexedDB) {
      done(localKey());
      return;
    }
    sessionKey(function (key) {
      done(key || localKey());
    });
  }

  function keyButton() {
    var box = el('div');
    var button = el('button', 'btn btn-secondary btn-block', '🔑 Show my private key');
    button.type = 'button';
    var shownKey = el('div', 'cannot-open-key');
    button.addEventListener('click', function () {
      if (shownKey.firstChild) {
        clear(shownKey);
        button.textContent = '🔑 Show my private key';
        return;
      }
      storedKey(function (key) {
        clear(shownKey);
        if (!key) {
          shownKey.appendChild(el('p', 'subtitle', 'No private key is stored in this browser.'));
          return;
        }
        button.textContent = '🙈 Hide private key';
        shownKey.appendChild(el('div', 'secret-warning', '⚠️ Anyone holding this key is this device. Store it somewhere safe; never share it.'));
        shownKey.appendChild(el('div', 'secret-warning', 'A restored key opens new messages. Messages sent to you before you restore it may not open.'));
        shownKey.appendChild(el('div', 'secret-value', key));
        if (navigator.clipboard && navigator.clipboard.writeText) {
          var copy = el('button', 'btn btn-secondary btn-sm', '⧉ Copy private key');
          copy.type = 'button';
          copy.addEventListener('click', function () {
            navigator.clipboard.writeText(key)['catch'](function () {});
          });
          shownKey.appendChild(copy);
        }
      });
    });
    box.appendChild(button);
    box.appendChild(shownKey);
    return box;
  }

  /**
   * Puts the page in place of the app. `options.secure` for a page that was
   * not served securely (its WebCrypto withheld), which says to open the
   * https:// address; `options.why`, a line of detail. Once only.
   */
  function show(options) {
    options = options || {};
    if (shown) return;
    shown = true;
    var root = document.getElementById('app') || document.body;
    clear(root);
    // Centred, as the welcome screen is (App.render).
    root.style.justifyContent = 'center';
    root.style.alignItems = 'center';
    var card = el('div', 'onboarding cannot-open');
    var lines;
    if (options.secure) {
      card.appendChild(el('h1', '', 'Retichat needs a secure page'));
      lines = ['Open this page at its https:// address.', 'Your identity and messages stay on this device, untouched.'];
    } else {
      card.appendChild(el('h1', '', 'This browser is too old for Retichat'));
      lines = [
        'Your identity and messages stay on this device, untouched.',
        'Open this page in an up-to-date browser. On an iPhone or iPad every browser uses the same engine, so that means updating iOS.',
        "If this device can't be updated, you can move your identity to another device: show your private key below, and import it there.",
      ];
    }
    for (var i = 0; i < lines.length; i++) card.appendChild(el('p', 'subtitle', lines[i]));
    if (options.why) card.appendChild(el('p', 'cannot-open-why', options.why));
    card.appendChild(keyButton());
    root.appendChild(card);
  }

  window.RetichatTooOld = {
    show: show,
    isShown: function () {
      return shown;
    },
  };

  if (!('noModule' in document.createElement('script'))) {
    show({ why: "This browser can't run JavaScript modules, which Retichat is made of." });
    return;
  }

  // Code the browser cannot read: a module that does not parse is reported
  // here, at the moment it would have run, and the app never starts.
  var unreadable = null;
  window.addEventListener('error', function (event) {
    var error = event && event.error;
    var message = (event && event.message) || '';
    if (unreadable === null && ((error && error.name === 'SyntaxError') || /SyntaxError/.test(message))) {
      unreadable = (error && error.message) || message;
    }
  });
  // Every module script of the page has run, or failed, by now.
  document.addEventListener('DOMContentLoaded', function () {
    if (unreadable !== null && !window.RetichatAppRan) show({ why: "This browser can't read Retichat's code (" + unreadable + ').' });
  });
})();
