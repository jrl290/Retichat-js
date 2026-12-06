// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Announces (RETICULUM_BEHAVIOUR.md §6.1–§6.3): their layout, how one is
// made and signed, and the checks a received one must pass. A stamp
// extension (§13.2) rides at the end of the app data.

import { concat, equal, readUintBE, uintBE } from './bytes.js';
import { Identity } from './identity.js';
import { destinationHashOf } from './names.js';
import { Context, DestinationType, PacketType, encodePacket } from './packet.js';
import { announceStampMaterial, stampExtension, takeStampOff } from './stamps.js';

export const ANNOUNCE_LENGTH = 148; // public key 64, name hash 10, random hash 10, signature 64
export const ANNOUNCE_WITH_RATCHET_LENGTH = 180; // and a 32-byte ratchet

/** The random hash: 5 random bytes, then the emission time in whole seconds, 5 bytes big-endian (§6.1). */
export function announceRandomHash(random5, emittedAt) {
  if (!(random5 instanceof Uint8Array) || random5.length !== 5) throw new TypeError('an announce takes 5 random bytes');
  return concat(random5, uintBE(Math.floor(emittedAt), 5));
}

/**
 * The bytes of an announce of one's own single destination (§6.1, §6.2).
 * `identity` must hold its private key. `ratchet` is the 32-byte public key
 * of the destination's newest ratchet, or null; `appData` is bytes or null.
 * `stamp`, the destination's 14-byte announce stamp or null, goes after the
 * app data in its extension, asking no link cost (§13.2).
 */
export async function buildAnnounce({ identity, nameHash, destinationHash, ratchet = null, appData = null, stamp = null, random5, emittedAt, context = Context.NONE }) {
  const randomHash = announceRandomHash(random5, emittedAt);
  const ratchetBytes = ratchet || new Uint8Array(0);
  const app = concat(appData || new Uint8Array(0), stamp ? stampExtension(stamp, 0) : new Uint8Array(0));
  const signature = await identity.sign(concat(destinationHash, identity.publicKey, nameHash, randomHash, ratchetBytes, app));
  return encodePacket({
    packetType: PacketType.ANNOUNCE,
    destinationType: DestinationType.SINGLE,
    destination: destinationHash,
    context,
    contextFlag: ratchet !== null,
    data: concat(identity.publicKey, nameHash, randomHash, ratchetBytes, signature, app),
  });
}

/**
 * Reads a received announce and applies the checks of §6.3 that need
 * nothing remembered: its length, its signature, and that the destination
 * hash belongs to the announced name hash and public key. Gives
 * `{ ok: true, ... }` with its fields, or `{ ok: false, reason }`.
 *
 * The signature covers the app data as received. Then a stamp extension at
 * its end, when its stamp is worth 23.5, comes off, and `linkCost` gives the
 * link cost it names in bits; otherwise the app data stays as received and
 * `linkCost` is null (§13.2). No announce is refused for its stamp (§13.5).
 */
export async function readAnnounce(packet) {
  const data = packet.data;
  const withRatchet = packet.contextFlag;
  if (data.length < (withRatchet ? ANNOUNCE_WITH_RATCHET_LENGTH : ANNOUNCE_LENGTH)) return { ok: false, reason: 'too short' };
  const publicKey = data.subarray(0, 64);
  const nameHash = data.subarray(64, 74);
  const randomHash = data.subarray(74, 84);
  let at = 84;
  let ratchet = null;
  if (withRatchet) {
    ratchet = data.slice(at, at + 32);
    at += 32;
  }
  const signature = data.subarray(at, at + 64);
  at += 64;
  const appData = at < data.length ? data.slice(at) : null;
  const identity = await Identity.fromPublicKey(publicKey);
  const signed = concat(packet.destination, publicKey, nameHash, randomHash, ratchet || new Uint8Array(0), appData || new Uint8Array(0));
  if (!(await identity.verify(signed, signature))) return { ok: false, reason: 'bad signature' };
  const expected = await destinationHashOf(nameHash, identity.hash);
  if (!equal(expected, packet.destination)) return { ok: false, reason: 'destination hash does not match the name and key' };
  const unstamped = takeStampOff(appData, announceStampMaterial(packet.destination, publicKey, nameHash));
  return {
    ok: true,
    destinationHash: packet.destination.slice(),
    identity,
    publicKey: identity.publicKey,
    nameHash: nameHash.slice(),
    randomHash: randomHash.slice(),
    emittedAt: readUintBE(randomHash.subarray(5, 10)),
    ratchet,
    appData: unstamped.appData,
    linkCost: unstamped.linkCost,
    pathResponse: packet.context === Context.PATH_RESPONSE,
  };
}
