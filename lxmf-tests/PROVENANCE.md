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

Everything listed in Reticulum-post's `js/PROVENANCE.md` was read before
this work began; nothing else of Retichat-js was opened for it.

Public standards, from memory of them: FIPS 180-4 (SHA-256, written out in
`sha256.js`), RFC 5869 (HKDF), and the msgpack specification.

Stock LXMF 1.1.1 in the workspace's `.venv` was used only as a package. Its
source was not opened.

## Not read

No LXMF implementation was opened, in any language, local or online: not
`LXMF-master`, LXMF's source in `.venv`, `LXMF-rust`, Retichat-js
`lib/rns/lxmf/` or any other part of `lib/rns/`, the test files at
Retichat-js's root, anything under `RFed/rust/` or `RFed/python/`, the phone
apps' code, or Sideband, NomadNet, MeshChat or any other LXMF program.

## Libraries

None. The code uses the browser's WebCrypto API (through `lib/reticulum/`)
and its own SHA-256 for stamp searches. The tests use Node's built-in
modules (`node:test`, `node:assert`, `node:fs`, `node:path`, `node:url`).
