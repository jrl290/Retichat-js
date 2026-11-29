// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The cryptographic building blocks (RETICULUM_BEHAVIOUR.md §2), on the
// browser's own WebCrypto: SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104),
// HKDF over SHA-256 (RFC 5869), AES-256-CBC (FIPS 197, SP 800-38A),
// X25519 (RFC 7748) and Ed25519 (RFC 8032). Nothing here is a third-party
// library. Every function is async, as WebCrypto is.

import { concat, fromBase64Url } from './bytes.js';

const subtle = globalThis.crypto.subtle;

// PKCS#8 wrappers for a raw 32-byte private key (RFC 8410): WebCrypto
// imports X25519 and Ed25519 private keys only in a container.
const PKCS8_X25519 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const PKCS8_ED25519 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
/** The X25519 base point, u = 9 (RFC 7748 §4.1), little-endian. */
const X25519_BASE_POINT = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 9 : 0));

/** `n` bytes from the browser's cryptographic generator (§2.6). */
export function systemRandom(n) {
  const out = new Uint8Array(n);
  for (let at = 0; at < n; at += 65536) {
    globalThis.crypto.getRandomValues(out.subarray(at, Math.min(n, at + 65536)));
  }
  return out;
}

/** The full SHA-256 of `bytes` (32 bytes). */
export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

/** The truncated hash: the first 16 bytes of SHA-256 (§2.1). */
export async function truncatedHash(bytes) {
  return (await sha256(bytes)).slice(0, 16);
}

/** HKDF over SHA-256 (§2.3): extract with `salt`, expand with `info`, `length` bytes. */
export async function hkdf(inputKey, salt, length = 64, info = new Uint8Array(0)) {
  const key = await subtle.importKey('raw', inputKey, 'HKDF', false, ['deriveBits']);
  const s = salt && salt.length ? salt : new Uint8Array(32);
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: s, info }, key, length * 8));
}

async function publicFromPrivate(cryptoKey) {
  const jwk = await subtle.exportKey('jwk', cryptoKey);
  return fromBase64Url(jwk.x);
}

/** An X25519 key pair whose private half is known. */
export class X25519Pair {
  constructor(privateKey, publicKey, cryptoKey) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.cryptoKey = cryptoKey;
  }

  /**
   * The pair for a 32-byte private key; X25519 clamps it itself (§2.2). The
   * public key is X25519 of the private key and the base point (RFC 7748
   * §6.1), worked out with WebCrypto's own deriveBits rather than read from a
   * JWK export, which WebKit has been seen to get wrong for X25519
   * (bugs.webkit.org 289693).
   */
  static async fromPrivate(privateKey) {
    if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) throw new TypeError('an X25519 private key is 32 bytes');
    const cryptoKey = await subtle.importKey('pkcs8', concat(PKCS8_X25519, privateKey), { name: 'X25519' }, false, ['deriveBits']);
    const base = await subtle.importKey('raw', X25519_BASE_POINT, { name: 'X25519' }, false, []);
    const publicKey = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: base }, cryptoKey, 256));
    return new X25519Pair(privateKey.slice(), publicKey, cryptoKey);
  }

  /** The 32-byte shared secret with `peerPublic`, or null when none can be agreed. */
  async agree(peerPublic) {
    try {
      const peer = await subtle.importKey('raw', peerPublic, { name: 'X25519' }, false, []);
      return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, this.cryptoKey, 256));
    } catch {
      return null;
    }
  }
}

/** An Ed25519 key pair whose private seed is known. */
export class Ed25519Pair {
  constructor(seed, publicKey, cryptoKey) {
    this.seed = seed;
    this.publicKey = publicKey;
    this.cryptoKey = cryptoKey;
  }

  /** The pair for a 32-byte seed (§2.2). */
  static async fromSeed(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('an Ed25519 seed is 32 bytes');
    const cryptoKey = await subtle.importKey('pkcs8', concat(PKCS8_ED25519, seed), { name: 'Ed25519' }, true, ['sign']);
    return new Ed25519Pair(seed.slice(), await publicFromPrivate(cryptoKey), cryptoKey);
  }

  /** The 64-byte signature of `message`. Ed25519 is deterministic. */
  async sign(message) {
    return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, this.cryptoKey, message));
  }
}

/** An Ed25519 public key, imported once and kept for checking signatures. */
export class Ed25519Public {
  constructor(publicKey) {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) throw new TypeError('an Ed25519 public key is 32 bytes');
    this.publicKey = publicKey.slice();
    this.cryptoKey = null;
  }

  /** True when `signature` is a valid signature of `message` by this key. */
  async verify(message, signature) {
    if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
    try {
      if (!this.cryptoKey) this.cryptoKey = await subtle.importKey('raw', this.publicKey, { name: 'Ed25519' }, false, ['verify']);
      return await subtle.verify({ name: 'Ed25519' }, this.cryptoKey, signature, message);
    } catch {
      return false;
    }
  }
}

const FULL_PADDING_BLOCK = new Uint8Array(16).fill(16);

/**
 * The token (§2.4) under one 64-byte key: the first 32 bytes are the HMAC
 * key, the last 32 the AES-256 key.
 */
export class TokenKey {
  constructor(hmacKey, aesKey) {
    this.hmacKey = hmacKey;
    this.aesKey = aesKey;
  }

  static async import(key) {
    if (!(key instanceof Uint8Array) || key.length !== 64) throw new TypeError('a token key is 64 bytes');
    const hmacKey = await subtle.importKey('raw', key.subarray(0, 32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    const aesKey = await subtle.importKey('raw', key.subarray(32, 64), { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']);
    return new TokenKey(hmacKey, aesKey);
  }

  /** The token of `plaintext` with the 16-byte `iv`: IV, AES-256-CBC with PKCS#7, then the HMAC tag. */
  async seal(plaintext, iv) {
    if (!(iv instanceof Uint8Array) || iv.length !== 16) throw new TypeError('a token IV is 16 bytes');
    const ciphertext = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, this.aesKey, plaintext));
    const signed = concat(iv, ciphertext);
    const tag = new Uint8Array(await subtle.sign('HMAC', this.hmacKey, signed));
    return concat(signed, tag);
  }

  /**
   * The plaintext of `token`, or null when it is refused: the tag is checked
   * first; then the padding's last byte must be 1 to 16 (§2.4).
   */
  async open(token) {
    if (!(token instanceof Uint8Array) || token.length < 64 || (token.length - 48) % 16 !== 0) return null;
    const signed = token.subarray(0, token.length - 32);
    const tag = token.subarray(token.length - 32);
    if (!(await subtle.verify('HMAC', this.hmacKey, tag, signed))) return null;
    const iv = token.subarray(0, 16);
    const ciphertext = token.subarray(16, token.length - 32);
    // WebCrypto checks PKCS#7 padding its own way. To apply §2.4's check
    // exactly, one block is added whose plaintext is a whole block of
    // padding, so WebCrypto removes only that block and leaves ours.
    const last = ciphertext.subarray(ciphertext.length - 16);
    const extra = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv: last }, this.aesKey, FULL_PADDING_BLOCK)).subarray(0, 16);
    let padded;
    try {
      padded = new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, this.aesKey, concat(ciphertext, extra)));
    } catch {
      return null;
    }
    const pad = padded[padded.length - 1];
    if (pad === 0 || pad > 16) return null;
    return padded.slice(0, padded.length - pad);
  }
}
