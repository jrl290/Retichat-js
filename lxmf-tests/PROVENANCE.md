# Provenance of the web client's LXMF code

The code in `lib/lxmf/` and its tests in `lxmf-tests/` (where this note
sits) were written with AI
assistance (Claude, an AI model made by Anthropic), working in a Claude Code
session from the written description `LXMF_BEHAVIOUR.md` and the vectors in
`vectors/lxmf_vectors.json`. They are MIT licensed, under the notice in this
repository's `LICENSE` (Copyright (c) 2026 jrl290); each file carries
`SPDX-License-Identifier: MIT`.

`lib/reticulum/` and `lib/post/` are copies of Reticulum-post's `js/` (the
browser's Reticulum library and its PostInterface, MIT, Copyright (c) 2026
James LaFarge); `lib/reticulum/SOURCE.txt` names the commit, and
`lxmf-tests/refresh-reticulum.sh` makes the copy again. Their own record is
Reticulum-post's `js/PROVENANCE.md`.

## Read

From Retichat-js, branch `lxmf-description` at
`d47e1f65529edb3f174aae25247b0bcf5f199884` (the base of branch
`browser-lxmf`):

- `LXMF_BEHAVIOUR.md`, in full.
- `vectors/lxmf_vectors.json`, in full (its structure, and every value the
  tests use).
- `vectors/make_lxmf_vectors.py`: run with `--check` (it reported that the
  vectors match and the rules hold); its code was not read.
- `LICENSE`.

Then the description's answers to L1 to L7, at `4f07443` of the same branch
(merged into `browser-lxmf` as `d70099a`): the changes to
`LXMF_BEHAVIOUR.md` from `d47e1f6` to `4f07443`, in full, with the sections
they touch, and the new vector `payload_nesting` and fifth
`delivery_announce_data` example. `make_lxmf_vectors.py --check` was run
again at that commit, and reported the same; its code was still not read.

Everything listed in Reticulum-post's `js/PROVENANCE.md` was read before
this work began; nothing else of Retichat-js was opened for it.

Later merges of `lxmf-description` were read as diffs of `LXMF_BEHAVIOUR.md`
alone, the last at `ca92d2a` (2026-11-30: §11.1's unconfirmed sends, and
§11.2's small curve library for browsers whose WebCrypto lacks one).

For announces made only when one is due (branch `rns-1.6-complete`,
2026-12-16), from the same branch at
`8f62070e53078c212d37d3300fa314e76430686e`:

- `LXMF_BEHAVIOUR.md`: that commit's change, read as a diff, then §1, §3, §4
  and §10 to §12 in full;
- `lib/lxmf/client.js` as far as the sending, `lib/lxmf/index.js`, and this
  folder's notes, its helpers, and the parts of its tests that announce;
- the lines of the scripts at the repository's root that make an `Endpoint`,
  ask for a path or name the stamp search, found with grep: two of them are
  in `app.js`, the import of the library and the call of the stamp search.
  Nothing else of `app.js` was opened before this code was written;
- then `announce_app_data.test.mjs` at the root, two of whose tests call the
  client's `announce()`.

After that code was committed, the same session read `app.js` to call it
there, and removed the client's `announced` option, which `app.js` did not
need.

For recording the interface id only once the PHP node has the announce (the
same branch and day), from the same branch at
`66e0654e42c28b1acef693f5ed97100e82fa6455`: that commit's change to
`LXMF_BEHAVIOUR.md`, read as a diff; and from Reticulum-post, what its
`js/PROVENANCE.md` lists for telling the application that the node took its
announce.

For the network stamp of the Distro's announces (the same branch and day),
which is `app.js`'s and changed no file of `lib/lxmf/`: the same diff; the
parts of `app.js` that make and keep a stamp, follow a hello, bring a backup
node in step and hand in the Distro's announce; `lib/distro.js`,
`lib/rfed.js` and `lib/rfed_backup.js`; and the tests at the repository's
root that run them. Alice in `test_app_source.mjs` is `identity_alice` of
Reticulum-post's `js/vectors/reticulum_vectors.json`, and her stamp was made
with `lib/reticulum`'s own search.

For asking for a route before a message goes directly (the same branch and
day), from the same branch at `ce07850dd77605c46fe682d109585f8fdd551445`:

- `LXMF_BEHAVIOUR.md`: that commit's change, read as a diff, then §6, §8.4,
  §8.5 and §11 in full;
- `lib/lxmf/client.js`; of `lib/reticulum/endpoint.js`, known destinations,
  announces, path requests and sends; `send` of `lib/post/post_interface.js`;
- the parts of `app.js` that send a message, a reaction and a Group envelope,
  follow them, ask for paths and take an announce;
- of the tests at the repository's root, the parts of `exchange_truth`,
  `message_newlines`, `attachments_receive`, `privacy_filter` and
  `lxmf_dedupe` that send to a contact or receive from one.

Once that code was written, a `git diff` in the Reticulum-post worktree also
showed the session changes to how the PHP node keeps paths and answers path
requests (`php/src/index.php` and two of its traits); nothing here was taken
from them. For a check against a running PHP node, the tables of its SQLite
database were listed.

For sending at most 287 bytes of content opportunistically (the same branch
and day): the change to `LXMF_BEHAVIOUR.md` §5.3, §6.1 and §6.4, read as a
diff, and the lines of this repository that name the old limit or its packet
sizes, found with grep. Some of those are in `vectors/make_lxmf_vectors.py`;
nothing more of that script was read. The name of LXMF's limit that `peer.py`
reports came with the task.

From Reticulum-post, what its `js/PROVENANCE.md` lists for path requests with
a stamp, done just before by the same session. The private key and the stamp
in `announce_record.test.js` are those of `announce_stamp` in its
`js/vectors/stamp_vectors.json`.

Public standards, from memory of them: FIPS 180-4 (SHA-256, written out in
`sha256.js`), RFC 5869 (HKDF), and the msgpack specification (its timestamp
extension too, for §2's timestamp keys).

The description's §4.1 points to LXMF-rust's `DISPLAY_NAMES.md` for how the
web client cleans a name. LXMF-rust is off limits to this work, so that file
was not opened; question L9 asks for what it says.

Stock LXMF 1.1.1 and RNS 1.5.2 in the workspace's `.venv` were used only
as packages: `lxmd --help`, `lxmd --exampleconfig` and `rnsd --help` for how
to run them, and their public API, as their documentation gives it, written
from memory in `lxmf-tests/e2e/peer.py`. Neither their source nor their
documentation was opened. Stock RNS 1.6.2 and LXMF 1.3.2, in an environment
of their own, were used the same way on 2026-12-16, as the programs of the
end-to-end run. The RFed spec (`~/Offline/Reticulum/RFed/spec/`),
which this work may read, was not needed and was not opened.

The end-to-end run uses Reticulum-post's `php/src` and
`python/RNS/Interfaces/PostInterface.py` from the checkout `RETICULUM_POST`
names (for these runs, branch `browser-js`), as programs to run. `rnsd`
loads that `PostInterface.py` from its config folder's `interfaces/`, where
the runner copies it: started with that folder empty, `rnsd` finds no
PostInterface anywhere else. The runner checks the copy and `rnsd`'s log for
it on every run.

## Not read

No LXMF implementation was opened, in any language, local or online: not
`LXMF-master`, LXMF's source in `.venv`, `LXMF-rust`, Retichat-js
`lib/rns/lxmf/` or any other part of `lib/rns/`, the test files at
Retichat-js's root except as given above, anything under `RFed/rust/` or
`RFed/python/`, the phone apps' code, or Sideband, NomadNet, MeshChat or any
other LXMF program.

## Libraries

None. The code uses the browser's WebCrypto API (through `lib/reticulum/`)
and its own SHA-256 for stamp searches. Where WebCrypto lacks X25519 or
Ed25519, `lib/reticulum/` (Reticulum-post's) takes the curve from
@noble/curves, which it carries in `lib/reticulum/vendor/` (README.md,
Dependencies). The tests use Node's built-in
modules (`node:test`, `node:assert`, `node:fs`, `node:path`, `node:url`).
