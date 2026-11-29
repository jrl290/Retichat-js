// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Packets (RETICULUM_BEHAVIOUR.md §5): the header, the packet hash, and the
// sizes that follow from Reticulum's MTU.

import { concat } from './bytes.js';
import { sha256 } from './crypto.js';

export const PacketType = Object.freeze({ DATA: 0, ANNOUNCE: 1, LINK_REQUEST: 2, PROOF: 3 });
export const DestinationType = Object.freeze({ SINGLE: 0, GROUP: 1, PLAIN: 2, LINK: 3 });

/** The context byte (§5.2), by what it is for. */
export const Context = Object.freeze({
  NONE: 0x00,
  RESOURCE_PART: 0x01,
  RESOURCE_ADVERTISEMENT: 0x02,
  RESOURCE_PART_REQUEST: 0x03,
  RESOURCE_HASHMAP_UPDATE: 0x04,
  RESOURCE_PROOF: 0x05,
  RESOURCE_CANCEL: 0x06,
  RESOURCE_REJECT: 0x07,
  CACHE_REQUEST: 0x08,
  REQUEST: 0x09,
  RESPONSE: 0x0a,
  PATH_RESPONSE: 0x0b,
  COMMAND: 0x0c,
  COMMAND_STATUS: 0x0d,
  CHANNEL: 0x0e,
  KEEPALIVE: 0xfa,
  IDENTIFY: 0xfb,
  CLOSE: 0xfc,
  RESERVED_LINK_PROOF: 0xfd,
  ROUND_TRIP: 0xfe,
  LINK_REQUEST_PROOF: 0xff,
});

export const MTU = 500;
export const HEADER_LENGTH = 19; // one address: flags, hops, destination, context
export const HEADER_WITH_TRANSPORT_LENGTH = 35; // with a transport id
/** The most data a packet carries: room for the larger header and one byte of access code. */
export const MAX_DATA = MTU - HEADER_WITH_TRANSPORT_LENGTH - 1; // 464
/** RNS's figure for one packet encrypted to an identity, with room for a transport id and an access code (§5.3). */
export const RNS_SINGLE_PLAINTEXT = Math.floor((MAX_DATA - 48 - 32) / 16) * 16 - 1; // 383
/** The most plaintext a packet encrypted to an identity carries with its one address: the MTU's limit (§5.3, §7.1). */
export const MAX_SINGLE_PLAINTEXT = Math.floor((MTU - HEADER_LENGTH - 48 - 32) / 16) * 16 - 1; // 399
/** The link MDU: the most plaintext in one link packet (§5.3). */
export const LINK_MDU = Math.floor((MTU - 1 - HEADER_LENGTH - 48) / 16) * 16 - 1; // 431
/** The most hops Reticulum allows; a packet received with this many or more is dropped (§5.6). */
export const MAX_HOPS = 128;

/** The flags byte for the given fields (§5.1). */
export function flagsOf({ headerType = 0, contextFlag = false, transportType = 0, destinationType, packetType }) {
  return ((headerType & 1) << 6) | ((contextFlag ? 1 : 0) << 5) | ((transportType & 1) << 4) | ((destinationType & 3) << 2) | (packetType & 3);
}

/**
 * The bytes of a packet. The browser writes header type 0, transport type 0
 * and 0 hops (§5.7); the other fields are here for tests and for reading
 * what transport nodes write.
 */
export function encodePacket({
  packetType,
  destinationType,
  destination,
  context = Context.NONE,
  data,
  contextFlag = false,
  headerType = 0,
  transportType = 0,
  transportId = null,
  hops = 0,
}) {
  if (!(destination instanceof Uint8Array) || destination.length !== 16) throw new TypeError('a destination hash is 16 bytes');
  if (!(data instanceof Uint8Array) || data.length < 1) throw new TypeError('a packet carries at least one byte of data');
  const flags = flagsOf({ headerType, contextFlag, transportType, destinationType, packetType });
  if (headerType === 1) {
    if (!(transportId instanceof Uint8Array) || transportId.length !== 16) throw new TypeError('a transport id is 16 bytes');
    return concat(Uint8Array.of(flags, hops), transportId, destination, Uint8Array.of(context), data);
  }
  return concat(Uint8Array.of(flags, hops), destination, Uint8Array.of(context), data);
}

/**
 * Reads a packet's header (§5.1). Gives null for bytes too short to hold
 * their header and one byte of data. A packet with an interface access code
 * (bit 7) is read only as far as its flags say; see `hasAccessCode`.
 */
export function decodePacket(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < 2) return null;
  const flags = raw[0];
  const packet = {
    raw,
    flags,
    hasAccessCode: (flags & 0x80) !== 0,
    headerType: (flags >> 6) & 1,
    contextFlag: ((flags >> 5) & 1) === 1,
    transportType: (flags >> 4) & 1,
    destinationType: (flags >> 2) & 3,
    packetType: flags & 3,
    hops: raw[1],
    transportId: null,
    destination: null,
    context: 0,
    data: null,
  };
  if (packet.hasAccessCode) return packet;
  const headerLength = packet.headerType === 1 ? HEADER_WITH_TRANSPORT_LENGTH : HEADER_LENGTH;
  if (raw.length < headerLength + 1) return null;
  let at = 2;
  if (packet.headerType === 1) {
    packet.transportId = raw.subarray(at, at + 16);
    at += 16;
  }
  packet.destination = raw.subarray(at, at + 16);
  packet.context = raw[at + 16];
  packet.data = raw.subarray(at + 17);
  return packet;
}

/**
 * The hashable part (§5.5): the flags with their top four bits cleared, then
 * the packet from offset 2 on, without the transport id.
 */
export function hashablePart(raw) {
  const flags = raw[0];
  const from = (flags >> 6) & 1 ? 18 : 2;
  return concat(Uint8Array.of(flags & 0x0f), raw.subarray(from));
}

/** The packet hash (§5.5): the full hash of the hashable part. */
export async function packetHash(raw) {
  return sha256(hashablePart(raw));
}
