// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge

/**
 * Every failure the library reports is a ReticulumError with a `code`:
 *
 *   closed               the link is closed, or closed while waiting
 *   not-up               the link is not up yet
 *   too-long             more than a packet can carry (§5.3)
 *   unknown-destination  no public key is known for the destination
 *   no-interface         no interface is attached, or it refused the packet
 *   timeout              a wait ran out
 *   lost                 the interface reported the packet lost (§5.7)
 *   refused              the other end refused, or we refused
 *   too-large            over the size the caller takes
 *   cancelled            the sender gave up
 *   rejected             the receiver refused or gave up
 *   corrupt              the data did not check out
 *   invalid              bytes that do not follow the format
 *   no-curves            WebCrypto lacks X25519 or Ed25519, and the library for it
 *                        could not be loaded (§2.2)
 */
export class ReticulumError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'ReticulumError';
    this.code = code;
  }
}
