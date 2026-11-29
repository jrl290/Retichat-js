#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 jrl290
#
# Refreshes lib/reticulum/ and lib/post/ from Reticulum-post's js/ folder:
# the browser's Reticulum library and its PostInterface, which the LXMF code
# in lib/lxmf/ builds on. Copies the files of one commit of a branch (by
# default browser-js), never a working tree, and records the commit in
# lib/reticulum/SOURCE.txt.
#
#   lxmf-tests/refresh-reticulum.sh [path to Reticulum-post] [branch]
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
repo=${1:-"$here/../Reticulum-post"}
branch=${2:-browser-js}
commit=$(git -C "$repo" rev-parse --verify "refs/heads/$branch^{commit}")
for part in reticulum post; do
  rm -rf "$here/lib/$part"
  mkdir -p "$here/lib/$part"
  git -C "$repo" archive "$commit" "js/$part" | tar -x -C "$here/lib/$part" --strip-components=2
done
cat > "$here/lib/reticulum/SOURCE.txt" <<NOTE
lib/reticulum/ and lib/post/ are copies of Reticulum-post's js/reticulum/ and
js/post/ at commit $commit (branch $branch), made by
lxmf-tests/refresh-reticulum.sh. They are MIT, under Reticulum-post's notice
(Copyright (c) 2026 James LaFarge). Change them there, then refresh.
NOTE
echo "lib/reticulum and lib/post refreshed from $branch at $commit"
