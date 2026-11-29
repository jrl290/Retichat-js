// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The hashes the web client works out where it cannot wait for a promise:
// an address to show or look up, a key into a store. They are the same as
// lib/reticulum's (RETICULUM_BEHAVIOUR.md §3, §4), computed at once with
// lib/lxmf/sha256.js instead of WebCrypto. Encryption and signatures stay
// with lib/reticulum, which is asynchronous.

import { sha256 } from './lxmf/sha256.js';
import { concat, toHex, utf8 } from './reticulum/bytes.js';
import { destinationName, NAME_HASH_LENGTH } from './reticulum/names.js';

export { sha256 };

/** The first 16 bytes of the SHA-256 of `bytes`. */
export function truncatedHash(bytes) {
  return sha256(bytes).slice(0, 16);
}

/** A name's hash: the first 10 bytes of the SHA-256 of the name in UTF-8. */
export function nameHash(name) {
  return sha256(utf8(destinationName(name))).slice(0, NAME_HASH_LENGTH);
}

/** An identity's hash, from its 64-byte public key. */
export function identityHash(publicKey) {
  return truncatedHash(publicKey);
}

/**
 * The address (destination hash) of `name` (such as 'lxmf.delivery', or an
 * array of its parts) for the identity whose hash is `ofIdentity` (16 bytes),
 * or for no identity.
 */
export function destinationHash(name, ofIdentity = null) {
  const nh = nameHash(name);
  return truncatedHash(ofIdentity ? concat(nh, ofIdentity) : nh);
}

/** The address of `name` for the identity with this 64-byte public key. */
export function addressOf(publicKey, name) {
  return destinationHash(name, identityHash(publicKey));
}

/** As addressOf, in lower-case hex, as the web client's stores keep addresses. */
export function addressHexOf(publicKey, name) {
  return toHex(addressOf(publicKey, name));
}
