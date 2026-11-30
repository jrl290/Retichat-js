// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The session's version (LXMF_BEHAVIOUR.md §11.1): a tab talks only to a
// shared worker of its own version, and when two versions meet, the one the
// site no longer serves stops (lib/session_boot.js). git archive, which
// deploy.sh puts the site up from, writes the commit's time and hash here
// (.gitattributes export-subst), so every commit put up is a version of its
// own. In a checkout it stays as written, the same for every tab and worker.

export const SESSION_VERSION = '$Format:%ct.%h$';
