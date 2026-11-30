# Stored keys and older browsers (web-stamps, 2026-11-30)

The upgrade check found it: in a browser whose WebCrypto lacks Ed25519 or
X25519, the new client could not open the identity stored here, and
`IdMgr.load()` wrote null over the key, then showed the welcome screen.
`DistroManager.init()` removed the Distro key the same way. Today's client
has the same line, but there it never fails.

James's rule (via the coordinator, 2026-11-30): a load failure never erases
or replaces a stored key: the identity, the Distro key, the ratchets.

## What the client does now

- `lib/browser_check.js` runs first. index.html loads it on its own,
  before app.js, and app.js imports it and waits for `browserReady` as its
  first statement. It checks that WebCrypto makes Ed25519 and X25519 keys.
  Where it cannot, a plain page takes the app's place: "This browser is too
  old for Retichat", that the identity and messages stay on this device,
  to open the page in an up-to-date browser (on an iPhone or iPad, updating
  iOS, as every browser there uses Safari's engine), and the reason.
  app.js never runs, so nothing reads or writes storage. It imports
  nothing and keeps to older JavaScript, so the page also shows where the
  rest of the code is too new for the browser to load.
- With a key stored, that page has "Show my private key": Settings' own
  two warnings, the stored key, and "Copy private key", so an identity on a
  device that cannot update can be moved to another. The button is offered
  only when what is stored is a key (128 hex characters).
- `lib/stored_keys.js` `openStoredKey(text)` opens a stored private key and
  writes nothing: `{ identity }`, `{ none: true }`, or `{ why }`.
- app.js opens the stored identity and Distro keys at its top, right after
  `DistroManager.init()` and before any other store reads or writes. One
  that does not open, for any reason, is left byte for byte: the page says
  "Your identity couldn't be opened" (or "Your Distro identity couldn't be
  opened"), that nothing was changed, and why; nothing below runs. Never
  the welcome screen, whose Create and Import would write over the key.
  `IdMgr.load()` and `App.start()` do the same, should a key fail later.
- `DistroManager.init()` never removes the stored key; it keeps `loadError`.
- Own ratchets were already left in place when refused (lib/reticulum
  ratchets.js: nothing is saved over a store that did not load).
  `PeerRatchets.init()` now keeps the entries it cannot read, carried
  through its saves, and never writes over a store it cannot parse.
  Expired entries are still dropped, as RETICULUM_BEHAVIOUR.md §16 says.

## Who it reaches

From blogs and bug trackers, not MDN, so approximate: Ed25519 came in
Safari 17, Firefox 129/130 and Chrome 137 (May 2025); X25519 in Firefox
130, WebKit around December 2024 to January 2025, and Chrome after an
intent to ship of November 2024. So older Chrome, and iPhones and iPads on
iOS from before early 2025.

Supporting such browsers with a JavaScript library for the two curves is
James's call (the coordinator has it).

## Checked

- `switch-tests/stored_keys.test.js`: `openStoredKey`, `DistroManager.init`
  with a storage that records every write (a key that does not open: no
  writes, byte for byte, why given), and the browser check.
- `browser_support_page.test.mjs`, the page tests in headless Chromium
  (written by a subagent under the old-tests rule, with the root page-test
  harness; run with RETICHAT_BOOT_TESTS=1). (a) No Ed25519/X25519, a whole
  profile (identity, Distro key, own and peer ratchets, a contact and its
  messages): the too-old page and its key button; (b) the same, empty
  storage: the page, no button; (c) a stored identity that is not a key:
  its page, no button; (d) a Distro key that is not one: its page, with the
  button. In each: no welcome screen, every stored key and value byte for
  byte, no IndexedDB database, no request for config.json or to the
  exchange. Each was shown to fail on the change it guards against (the
  Distro key removed, the identity written over, the early check or the
  browser check not stopping the app).
- Two older root tests follow the code (the subagent): the guard of
  index.html's scripts in `distro_sent_sync.test.mjs` admits
  lib/browser_check.js and checks that it imports nothing; the check of
  App.start's source in `distro_channels.test.mjs` reads its new form.
- The real app on the local rig, one origin. Today's client (an archive of
  main f550fce): a profile with the stock peer, a conversation with a file
  and an image, and a channel post. Then this client, with WebCrypto made
  to refuse Ed25519 and X25519: the too-old page, app.js never ran, all 20
  stored values unchanged and no new database; "Show my private key"
  showed exactly the stored key. Then this client as it is: the same
  identity, every message and the attachment bytes, sending and receiving
  both ways, and the channel post. Then today's client again: the profile,
  every message, receiving both ways. On a fresh origin: a new user in
  such a browser gets the page with nothing written; a stored identity
  that is not a key, and a Distro key that is not one, each get their page,
  with nothing written.
