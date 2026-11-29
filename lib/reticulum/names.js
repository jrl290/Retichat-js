// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Destination names and hashes (RETICULUM_BEHAVIOUR.md §4.1).

import { concat, utf8 } from './bytes.js';
import { sha256, truncatedHash } from './crypto.js';

export const NAME_HASH_LENGTH = 10;

/** The plain destination path requests go to (§6.4). */
export const PATH_REQUEST_NAME = 'rnstransport.path.request';

/**
 * A destination name from an app name and aspects, joined by dots. Takes
 * either the joined string or an array of the parts; no part may contain a
 * dot or be empty.
 */
export function destinationName(name) {
  const parts = Array.isArray(name) ? name : String(name).split('.');
  if (parts.length === 0) throw new TypeError('a destination name needs an app name');
  for (const part of parts) {
    if (typeof part !== 'string' || part.length === 0) throw new TypeError('a destination name part is a non-empty string');
    if (Array.isArray(name) && part.includes('.')) throw new TypeError('an app name or aspect may not contain a dot');
  }
  return parts.join('.');
}

/** The name hash: the first 10 bytes of the hash of the name, as UTF-8. */
export async function nameHashOf(name) {
  return (await sha256(utf8(destinationName(name)))).slice(0, NAME_HASH_LENGTH);
}

/**
 * The destination hash for a name hash and an identity hash: the truncated
 * hash of the two. With no identity (a plain destination), of the name hash
 * alone.
 */
export async function destinationHashOf(nameHash, identityHash = null) {
  return truncatedHash(identityHash ? concat(nameHash, identityHash) : nameHash);
}

/** The destination hash for a name and an identity (or null). */
export async function destinationHashFor(name, identity = null) {
  return destinationHashOf(await nameHashOf(name), identity ? identity.hash : null);
}
