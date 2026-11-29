// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The browser's signed registration at its PHP node (spec/POST.md §3, §4):
// the bytes it signs, and the session token it decrypts from the answer.

import { concat, fromHex, toHex, uintBE, utf8 } from '../reticulum/bytes.js';

/** §4.2: the domain every registration signs first. */
export const REGISTER_DOMAIN = 'reticulum-post/register/v1';

const LOWER_HEX = /^[0-9a-f]+$/;

/** True when `value` is `length` lower-case hex characters. */
export function isLowerHex(value, length) {
  return typeof value === 'string' && value.length === length && LOWER_HEX.test(value);
}

/** §4.2: lp(x), the length of x as an unsigned 16-bit big-endian number, then x. */
export function lp(bytes) {
  if (bytes.length > 0xffff) throw new RangeError(`a signed field of ${bytes.length} bytes is longer than lp() carries`);
  return concat(uintBE(bytes.length, 2), bytes);
}

/**
 * A browser's signed registration (§4.1, §4.2). `identity` must hold its
 * private key; `challenge` is the node's, 96 lower-case hex, exactly as it
 * gave it. A browser carries no transport and no peer, so the last four
 * signed fields are empty. Gives `{ body, signed }`: the request's body, and
 * the bytes its signature covers.
 */
export async function signRegistration(identity, { name, bitrate, mtu, mode }, challenge) {
  if (!isLowerHex(challenge, 96)) throw new TypeError('a challenge is 96 lower-case hex characters');
  const metadata = { client: 'rns-js', implementation: 'PostInterface', mode };
  const empty = new Uint8Array(0);
  const signed = concat(
    lp(utf8(REGISTER_DOMAIN)),
    lp(fromHex(challenge)),
    lp(identity.publicKey),
    lp(utf8(name)),
    lp(uintBE(bitrate, 8)),
    lp(uintBE(mtu, 4)),
    lp(utf8(metadata.client)),
    lp(uintBE(mode, 1)),
    lp(empty), // metadata.transport
    lp(empty), // metadata.peer_url
    lp(empty), // metadata.peer_interface_id
    lp(empty), // metadata.peer_session_token
  );
  const body = {
    name,
    bitrate,
    mtu,
    metadata,
    registration: {
      version: 1,
      public_key: toHex(identity.publicKey),
      challenge,
      signature: toHex(await identity.sign(signed)),
    },
  };
  return { body, signed };
}

/**
 * §4.6: the session token of a signed registration's answer: its
 * `session_token_encrypted` decrypted with the browser's own identity, as
 * Reticulum decrypts to an identity, without ratchets. Gives the token, or
 * null when it does not decrypt or is not 64 lower-case hex characters.
 * There is never a plaintext token to fall back to.
 */
export async function decryptSessionToken(identity, encryptedHex) {
  if (typeof encryptedHex !== 'string' || encryptedHex.length === 0 || encryptedHex.length % 2 !== 0 || !LOWER_HEX.test(encryptedHex)) return null;
  let opened;
  try {
    opened = await identity.decrypt(fromHex(encryptedHex));
  } catch {
    return null;
  }
  if (!opened) return null;
  let token;
  try {
    token = new TextDecoder('utf-8', { fatal: true }).decode(opened.plaintext);
  } catch {
    return null;
  }
  return isLowerHex(token, 64) ? token : null;
}
