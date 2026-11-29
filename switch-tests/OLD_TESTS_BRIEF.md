# The old root tests: the brief for the sessions that port them

The web client (Retichat-js, worktree `~/Offline/Reticulum/Retichat-js-web-switch`,
branch `web-switch`) has moved its networking off `lib/rns/` (a translation of
Mark Qvist's Python RNS and LXMF) onto three libraries written from written
descriptions:

- `lib/reticulum/` (Reticulum: endpoint, identities, links, requests, Resources,
  msgpack) and `lib/post/` (the PostInterface to the PHP node). Both are copies
  of Reticulum-post's `js/` (worktree `~/Offline/Reticulum/Reticulum-post-browser-js`);
  their API is `~/Offline/Reticulum/Reticulum-post-browser-js/js/API.md`, their own
  tests are in that worktree's `js/test/`.
- `lib/lxmf/` (the web client's LXMF client, from `LXMF_BEHAVIOUR.md`), with its
  tests in `lxmf-tests/`.
- The app's own modules directly in `lib/` (`hashes.js`, `retichat_message.js`,
  `rfed_channel.js`, `ratchet_store.js`, and the older ones), with tests in
  `switch-tests/`.

`app.js` already runs on them (it works in a real browser against stock nodes).
`switch-tests/SWITCH_NOTES.md` lists what changed in meaning.

The test files at the repository's root (`*.test.mjs`, their helpers `test_*.mjs`,
and the JSON vectors beside them) were written against the old code. Most import
`lib/rns/`, `lib/shims/`, `msgpackr`, `@noble/*` or `aes-js`, directly or through a
helper. When none does, `lib/rns/` and `lib/shims/` are deleted.

## Your job

For every root test file, either:

- **port it**: rewrite it against the new API (`lib/reticulum`, `lib/post`,
  `lib/lxmf`, the `lib/` modules, and `app.js` as it is now), keeping what it
  checks about the web client's behaviour; or
- **drop it**: delete it, when it only tested the translation's insides (how
  `lib/rns` built a packet, ran a link, kept a ratchet...). Say what covers
  that behaviour now, if anything does (the libraries' own tests, the vectors,
  `lxmf-tests/`, `switch-tests/`), or that nothing needs to.

Record every file, one row each, in `switch-tests/OLD_TESTS.md`: the file,
**ported** or **dropped**, and one line why (for a port, what it checks; for a
drop, what covers it now). Keep the file in the order you go, and keep it up
to date as you work, so that work survives if your context is compacted.

## Rules

**Never change the libraries' API to look like the old one.** `app.js` and the
tests adapt to the libraries. You never edit `lib/reticulum/`, `lib/post/` or
`lib/lxmf/`. Do not edit `app.js` or the modules in `lib/` either: when a ported
test shows the app does something wrong, or a test needs a hook the app does not
have, write it under "For the switch session" at the end of `OLD_TESTS.md`
(the test, what it expected, what happened) and go on. Never weaken a test to
make it pass.

You may edit: the root test files and helpers, `package.json` (its
devDependencies exist for the old code), `.htaccess` (see below), and
`switch-tests/OLD_TESTS.md`.

**What you may read:**
- The root test files, helpers and JSON vectors, `package.json`, `.htaccess`,
  `debug.html`, `debug-standalone.html`, `deploy.sh`, `verify-deploy.sh`.
- `index.html`, `app.js`, everything in `lib/` except `lib/rns/` and
  `lib/shims/`, `switch-tests/`, `lxmf-tests/`, `LXMF_BEHAVIOUR.md`, `vectors/`
  (read only: never change `LXMF_BEHAVIOUR.md` or `vectors/`).
- From Reticulum-post (`~/Offline/Reticulum/Reticulum-post-browser-js`): `js/`
  (except `js/vectors/make_reticulum_vectors.py`: you may run it with `--check`
  as `.venv/bin/python -I`, with `TMPDIR` set to your scratchpad, but do not read
  it), `php/`, `tools/`, `python/README.md`, `python/check_postinterface_152.py`,
  `python/RNS/Interfaces/PostInterface.py`. Nothing else under `python/RNS/`.
- `~/Offline/Reticulum/DESIGN_PRINCIPLES.md`, and RFed's spec,
  `~/Offline/Reticulum/RFed/spec/`.
- Stock RNS 1.5.2 and LXMF 1.1.1 from `~/Offline/Reticulum/.venv`, as black boxes
  only: run `rnsd`, `lxmd`, and scripts against their public API; their manual
  may be read for how to use the API.
- Public standards: the RFCs for X25519, Ed25519, HKDF, HMAC; AES (FIPS 197);
  the msgpack spec.

**Never open:**
- `lib/rns/` and `lib/shims/` (a test that imports them may be read; the files
  it imports may not).
- `~/Offline/Reticulum/Reticulum-master` and `LXMF-master`, the RNS or LXMF
  source in `.venv` site-packages or any other copy, or any other Reticulum or
  LXMF implementation in any language, local or online, including JS packages
  on npm and GitHub.
- The Rust ports and their relatives: `Reticulum-rust`, `LXMF-rust`, `RFed-rust`,
  `app-links`, the phone apps' code, microReticulum, RTNode; anything under
  `RFed/rust/` or `RFed/python/`.
- `protocol-markdowns/` and `CHECK_THESE_THINGS_FIRST.md` (both quote code).
- Other sessions' transcripts, `~/Library/Application Support/Claude/side-session-notes/`,
  and the project memory notes.
- The source of Sideband, NomadNet, MeshChat or any other LXMF program.

**Offload tools:** do not use `offload_recall`, `offload_research`,
`offload_brief` or `offload_search`. Use `offload_read` only with explicit paths
from the list above. `offload run` and `offload_triage` on your own logs are
fine. This overrides any note about offload tools you are given.

**Third-party code** may be added only under MIT, ISC, BSD or Apache-2.0, and
never anything derived from Reticulum or LXMF code. Prefer none: the tests
should need nothing outside the repository.

**Workspace:**
- Do not commit, push, merge or deploy. Never run `git reset --hard`,
  `git checkout -- <path>`, `git restore`, `git clean -f` or `git stash`.
- No simulators or emulators. Do not touch production: retichat.com, selectiv,
  the NAS. A test that starts headless Chromium on the page is fine.
- Give each RNS instance its own config folder in your scratchpad; never use
  `~/.reticulum`. `check_postinterface_152.py` connects to the live selectiv
  node by default: always point it at a local `php -S` node.
- Node and some tools here run under Rosetta: a new process that hangs at start
  in state U is Rosetta, not your code.
- Run long commands in the background or under `offload run --`.

**`.htaccess`:** `index.html`'s import map now holds only `buffer`, so the
Content-Security-Policy hash for it changes. The new map's hash, SHA-256 of the
script element's text in base64, is
`sha256-Q1V/U1pbqB3yAXDMWmJF+96Zg+ED2gANG75QBsnH7nk=`.
`content_security_policy.test.mjs` pins it; update `.htaccess` so that test
passes, and check the rest of the policy still fits (the page loads `buffer`
from esm.sh, and nothing from the old map).

## Done

Every root file is ported or dropped and listed in `OLD_TESTS.md`; no root file
imports `lib/rns/`, `lib/shims/`, `msgpackr`, `@noble/*` or `aes-js`, directly or
through a helper; `npm test` passes, and `RETICHAT_BOOT_TESTS=1 npm test`
(which starts headless Chromium) too, or each failure is written under "For the
switch session". Report in plain words, with the counts ported and dropped.
