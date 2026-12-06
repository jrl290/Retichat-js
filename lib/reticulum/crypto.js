// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The cryptographic building blocks (RETICULUM_BEHAVIOUR.md §2), on the
// browser's own WebCrypto: SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104),
// HKDF over SHA-256 (RFC 5869), AES-256-CBC (FIPS 197, SP 800-38A),
// X25519 (RFC 7748) and Ed25519 (RFC 8032). Where WebCrypto lacks X25519 or
// Ed25519, that curve comes from @noble/curves, kept in vendor/ and imported
// only then (§2.2, `curves()`). Every function is async, as WebCrypto is.

import { concat, equal, fromBase64Url, fromHex } from './bytes.js';
import { ReticulumError } from './errors.js';

const subtle = globalThis.crypto?.subtle;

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

// The two curves, each as WebCrypto gives it or as the library does. `key`
// is what an own key pair keeps for its private half: a CryptoKey that
// cannot be exported, or, from the library, the private bytes themselves.

/** X25519 on WebCrypto. */
const WEB_X25519 = {
  source: 'webcrypto',
  /**
   * The public key is X25519 of the private key and the base point (RFC
   * 7748 §6.1), worked out with WebCrypto's own deriveBits rather than read
   * from a JWK export, which WebKit has been seen to get wrong for X25519
   * (bugs.webkit.org 289693).
   */
  async open(privateKey) {
    const key = await subtle.importKey('pkcs8', concat(PKCS8_X25519, privateKey), { name: 'X25519' }, false, ['deriveBits']);
    const base = await subtle.importKey('raw', X25519_BASE_POINT, { name: 'X25519' }, false, []);
    return { key, publicKey: new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: base }, key, 256)) };
  },
  async agree(key, peerPublic) {
    const peer = await subtle.importKey('raw', peerPublic, { name: 'X25519' }, false, []);
    return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, key, 256));
  },
  /** The public keys of many private keys at once, as `open` works them out, with the base point imported once. */
  async publicKeys(privateKeys) {
    const base = await subtle.importKey('raw', X25519_BASE_POINT, { name: 'X25519' }, false, []);
    return Promise.all(
      privateKeys.map(async (privateKey) => {
        const key = await subtle.importKey('pkcs8', concat(PKCS8_X25519, privateKey), { name: 'X25519' }, false, ['deriveBits']);
        return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: base }, key, 256));
      }),
    );
  },
};

/** Ed25519 on WebCrypto. */
const WEB_ED25519 = {
  source: 'webcrypto',
  async open(seed) {
    const key = await subtle.importKey('pkcs8', concat(PKCS8_ED25519, seed), { name: 'Ed25519' }, true, ['sign']);
    const jwk = await subtle.exportKey('jwk', key);
    return { key, publicKey: fromBase64Url(jwk.x) };
  },
  async sign(key, message) {
    return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, key, message));
  },
  /** What `verify` takes for a public key, made once per key. */
  async verifier(publicKey) {
    return subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify']);
  },
  async verify(verifier, message, signature) {
    return subtle.verify({ name: 'Ed25519' }, verifier, signature, message);
  },
};

// The library takes Uint8Arrays only, where WebCrypto takes any BufferSource.
function u8(data) {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return new Uint8Array(data);
}

/** X25519 from @noble/curves' `x25519`, which clamps the private key and refuses an all-zero secret as WebCrypto does. */
function libraryX25519(x25519) {
  return {
    source: 'library',
    async open(privateKey) {
      return { key: privateKey.slice(), publicKey: x25519.getPublicKey(privateKey) };
    },
    async agree(key, peerPublic) {
      return x25519.getSharedSecret(key, u8(peerPublic));
    },
    async publicKeys(privateKeys) {
      return privateKeys.map((privateKey) => x25519.getPublicKey(privateKey));
    },
  };
}

/**
 * Ed25519 from @noble/curves' `ed25519`. It verifies by RFC 8032's own rules
 * (`zip215: false`): canonical encodings only, S below the group order, and
 * no public key of small order.
 */
function libraryEd25519(ed25519) {
  return {
    source: 'library',
    async open(seed) {
      return { key: seed.slice(), publicKey: ed25519.getPublicKey(seed) };
    },
    async sign(key, message) {
      return ed25519.sign(u8(message), key);
    },
    async verifier(publicKey) {
      return publicKey;
    },
    async verify(verifier, message, signature) {
      return ed25519.verify(signature, u8(message), verifier, { zip215: false });
    },
  };
}

// The answers a curve must give before it is used (§2.2): RFC 7748 §6.1,
// Alice's key pair and her secret with Bob, and RFC 8032 §7.1, TEST 1, the
// empty message.
const RFC7748 = {
  alicePrivate: '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
  alicePublic: '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
  bobPublic: 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
  shared: '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
};
const RFC8032_TEST1 = {
  seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
  publicKey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  signature: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
};

async function x25519Answers(curve) {
  try {
    const { key, publicKey } = await curve.open(fromHex(RFC7748.alicePrivate));
    return equal(publicKey, fromHex(RFC7748.alicePublic)) && equal(await curve.agree(key, fromHex(RFC7748.bobPublic)), fromHex(RFC7748.shared));
  } catch {
    return false;
  }
}

async function ed25519Answers(curve) {
  try {
    const { key, publicKey } = await curve.open(fromHex(RFC8032_TEST1.seed));
    if (!equal(publicKey, fromHex(RFC8032_TEST1.publicKey))) return false;
    const signature = await curve.sign(key, new Uint8Array(0));
    if (!equal(signature, fromHex(RFC8032_TEST1.signature))) return false;
    const verifier = await curve.verifier(publicKey);
    const forged = signature.slice();
    forged[0] ^= 1;
    return (await curve.verify(verifier, new Uint8Array(0), signature)) === true && (await curve.verify(verifier, new Uint8Array(0), forged)) === false;
  } catch {
    return false;
  }
}

/** The library, as a URL beside this module, so it is fetched from wherever the library itself is served. */
const LIBRARY = new URL('./vendor/noble-curves/ed25519.js', import.meta.url).href;

async function chooseCurves() {
  const [webX, webEd] = await Promise.all([x25519Answers(WEB_X25519), ed25519Answers(WEB_ED25519)]);
  if (webX && webEd) return { x25519: WEB_X25519, ed25519: WEB_ED25519 };
  const missing = [webX ? null : 'X25519', webEd ? null : 'Ed25519'].filter(Boolean).join(' and ');
  let noble;
  try {
    noble = await import(LIBRARY);
  } catch (e) {
    const failure = new ReticulumError('no-curves', `this browser's WebCrypto lacks ${missing}, and the library for it could not be loaded from ${LIBRARY}: ${e?.message || e}`);
    // Why it could not: a SyntaxError means this browser cannot read it at all.
    failure.cause = e;
    throw failure;
  }
  const x25519 = webX ? WEB_X25519 : libraryX25519(noble.x25519);
  const ed25519 = webEd ? WEB_ED25519 : libraryEd25519(noble.ed25519);
  if (!(await x25519Answers(x25519)) || !(await ed25519Answers(ed25519))) {
    throw new ReticulumError('no-curves', `this browser's WebCrypto lacks ${missing}, and the library loaded from ${LIBRARY} does not give RFC 7748's and RFC 8032's answers`);
  }
  return { x25519, ed25519 };
}

let chosen = null;

function chosenCurves() {
  if (!chosen) {
    chosen = chooseCurves();
    // A library that could not be loaded is tried again at the next call.
    chosen.catch(() => (chosen = null));
  }
  return chosen;
}

/**
 * Where X25519 and Ed25519 come from (§2.2), worked out once: WebCrypto,
 * where it has the curve and gives RFC 7748's and RFC 8032's answers with
 * it; otherwise @noble/curves from vendor/, imported only then. Resolves to
 * `{ x25519, ed25519 }`, each 'webcrypto' or 'library'. Rejects with a
 * ReticulumError 'no-curves' when the library is needed and cannot be loaded
 * (or gives wrong answers); the next call tries again. Every key operation
 * waits for it, so calling it first only lets a caller learn the outcome
 * before anything else.
 */
export async function curves() {
  const { x25519, ed25519 } = await chosenCurves();
  return { x25519: x25519.source, ed25519: ed25519.source };
}

/** The X25519 public keys of `privateKeys` (32 bytes each), on the curve chosen for this browser: the candidates of a link key search (§13.3). */
export async function x25519PublicKeys(privateKeys) {
  return (await chosenCurves()).x25519.publicKeys(privateKeys);
}

/** An X25519 key pair whose private half is known. */
export class X25519Pair {
  constructor(privateKey, publicKey, key, curve) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this._key = key;
    this._curve = curve;
  }

  /** The pair for a 32-byte private key; X25519 clamps it itself (§2.2). */
  static async fromPrivate(privateKey) {
    if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) throw new TypeError('an X25519 private key is 32 bytes');
    const curve = (await chosenCurves()).x25519;
    const { key, publicKey } = await curve.open(privateKey);
    return new X25519Pair(privateKey.slice(), publicKey, key, curve);
  }

  /** The 32-byte shared secret with `peerPublic`, or null when none can be agreed. */
  async agree(peerPublic) {
    try {
      return await this._curve.agree(this._key, peerPublic);
    } catch {
      return null;
    }
  }
}

/** An Ed25519 key pair whose private seed is known. */
export class Ed25519Pair {
  constructor(seed, publicKey, key, curve) {
    this.seed = seed;
    this.publicKey = publicKey;
    this._key = key;
    this._curve = curve;
  }

  /** The pair for a 32-byte seed (§2.2). */
  static async fromSeed(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('an Ed25519 seed is 32 bytes');
    const curve = (await chosenCurves()).ed25519;
    const { key, publicKey } = await curve.open(seed);
    return new Ed25519Pair(seed.slice(), publicKey, key, curve);
  }

  /** The 64-byte signature of `message`. Ed25519 is deterministic. */
  async sign(message) {
    return this._curve.sign(this._key, message);
  }
}

/** An Ed25519 public key, made ready once and kept for checking signatures. */
export class Ed25519Public {
  constructor(publicKey) {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) throw new TypeError('an Ed25519 public key is 32 bytes');
    this.publicKey = publicKey.slice();
    this._verifier = null;
  }

  /** True when `signature` is a valid signature of `message` by this key. */
  async verify(message, signature) {
    if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
    // Outside the try: no curve to check with is not a bad signature, and the caller hears why.
    const curve = (await chosenCurves()).ed25519;
    try {
      if (!this._verifier) this._verifier = await curve.verifier(this.publicKey);
      return (await curve.verify(this._verifier, message, signature)) === true;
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
