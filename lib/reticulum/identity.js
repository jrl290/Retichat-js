// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Identities (RETICULUM_BEHAVIOUR.md §3): an X25519 key pair for
// encryption and an Ed25519 key pair for signing. An Identity made from a
// public key can check signatures and be encrypted to; one made from a
// private key can also sign and decrypt.

import { concat, equal, toHex } from './bytes.js';
import { Ed25519Pair, Ed25519Public, TokenKey, X25519Pair, hkdf, sha256, systemRandom, truncatedHash } from './crypto.js';

export const PUBLIC_KEY_LENGTH = 64;
export const PRIVATE_KEY_LENGTH = 64;
export const HASH_LENGTH = 16;
export const RATCHET_ID_LENGTH = 10;

/** The ratchet id: the first 10 bytes of the hash of a ratchet's public key (§2.1, §3.2). */
export async function ratchetIdOf(ratchetPublicKey) {
  return (await sha256(ratchetPublicKey)).slice(0, RATCHET_ID_LENGTH);
}

/** The 64-byte token key for a shared secret, salted with an identity hash or link id (§2.3). */
export async function deriveTokenKey(sharedSecret, salt) {
  return TokenKey.import(await hkdf(sharedSecret, salt, 64));
}

export class Identity {
  constructor(publicKey, hash, encryptionPair, signingPair) {
    /** The 64-byte public key: X25519 public key, then Ed25519 public key. */
    this.publicKey = publicKey;
    /** The 16-byte identity hash. */
    this.hash = hash;
    this.hashHex = toHex(hash);
    this.encryptionPublic = publicKey.subarray(0, 32);
    this.signingPublic = publicKey.subarray(32, 64);
    this._encryption = encryptionPair; // X25519Pair, own identities only
    this._signing = signingPair; // Ed25519Pair, own identities only
    this._verifier = new Ed25519Public(this.signingPublic);
  }

  /** An identity known by its 64-byte public key. */
  static async fromPublicKey(publicKey) {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_LENGTH) {
      throw new TypeError('an identity public key is 64 bytes');
    }
    const key = publicKey.slice();
    return new Identity(key, await truncatedHash(key), null, null);
  }

  /** An identity of one's own, from its 64-byte private key as stored (§3.1). */
  static async fromPrivateKey(privateKey) {
    if (!(privateKey instanceof Uint8Array) || privateKey.length !== PRIVATE_KEY_LENGTH) {
      throw new TypeError('an identity private key is 64 bytes');
    }
    const encryption = await X25519Pair.fromPrivate(privateKey.subarray(0, 32));
    const signing = await Ed25519Pair.fromSeed(privateKey.subarray(32, 64));
    const publicKey = concat(encryption.publicKey, signing.publicKey);
    return new Identity(publicKey, await truncatedHash(publicKey), encryption, signing);
  }

  /** A new identity of one's own, from `random` (the system generator by default). */
  static async create(random = systemRandom) {
    return Identity.fromPrivateKey(concat(random(32), random(32)));
  }

  /** True when this identity holds its private keys. */
  get canSign() {
    return this._signing !== null;
  }

  /** The 64-byte private key as stored: X25519 private key, then Ed25519 seed. */
  get privateKey() {
    if (!this._encryption) throw new Error('this identity has no private key');
    return concat(this._encryption.privateKey, this._signing.seed);
  }

  /** The same identity without its private keys. */
  publicOnly() {
    return new Identity(this.publicKey, this.hash, null, null);
  }

  /** True when `other` is the same identity. */
  sameAs(other) {
    return !!other && equal(this.publicKey, other.publicKey);
  }

  /** The 64-byte Ed25519 signature of `message` (§3.4). */
  async sign(message) {
    if (!this._signing) throw new Error('this identity has no private key');
    return this._signing.sign(message);
  }

  /** True when `signature` is this identity's signature of `message` (§3.4). */
  async verify(message, signature) {
    return this._verifier.verify(message, signature);
  }

  /**
   * Encrypts `plaintext` to this identity (§3.2): to `ratchet` (a 32-byte
   * X25519 public key) when one is given, otherwise to the identity's own
   * X25519 key. `random` gives the ephemeral key and the token's IV.
   */
  async encrypt(plaintext, { ratchet = null, random = systemRandom } = {}) {
    const ephemeral = await X25519Pair.fromPrivate(random(32));
    const target = ratchet || this.encryptionPublic;
    const shared = await ephemeral.agree(target);
    if (!shared) throw new Error('no key could be agreed with the target key');
    const key = await deriveTokenKey(shared, this.hash);
    return concat(ephemeral.publicKey, await key.seal(plaintext, random(16)));
  }

  /**
   * Decrypts a ciphertext made for this identity (§3.3). `ratchets` are the
   * destination's ratchet key pairs, newest first. Gives `{ plaintext,
   * ratchet }` (the X25519Pair that opened it, or null for the identity key),
   * or null when no key opens it. The newest ratchet and the identity key are
   * tried before older ratchets; only one key can open a token, so the order
   * changes only the time taken (§3.3).
   */
  async decrypt(ciphertext, { ratchets = [], enforceRatchets = false } = {}) {
    if (!this._encryption) throw new Error('this identity has no private key');
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length <= 32) return null;
    const ephemeralPublic = ciphertext.subarray(0, 32);
    const token = ciphertext.subarray(32);
    const order = [];
    if (ratchets.length) order.push(ratchets[0]);
    if (!enforceRatchets) order.push(null);
    for (let i = 1; i < ratchets.length; i++) order.push(ratchets[i]);
    for (const ratchet of order) {
      const pair = ratchet || this._encryption;
      const shared = await pair.agree(ephemeralPublic);
      if (!shared) continue;
      const key = await deriveTokenKey(shared, this.hash);
      const plaintext = await key.open(token);
      if (plaintext) return { plaintext, ratchet };
    }
    return null;
  }
}
