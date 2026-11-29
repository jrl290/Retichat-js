// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The ratchets of one's own destination (RETICULUM_BEHAVIOUR.md §4.3), and
// the signed store that keeps them.

import { X25519Pair } from './crypto.js';
import * as msgpack from './msgpack.js';

/** A destination rotates when more than this many seconds have passed since its last rotation. */
export const RATCHET_ROTATION_SECONDS = 1800;
/** How many ratchets a destination keeps, newest first. */
export const RATCHETS_KEPT = 512;
/** A ratchet announced by someone else is used while it is younger than this (§3.2, §11). */
export const REMEMBERED_RATCHET_SECONDS = 30 * 24 * 60 * 60;

const STORE_KEYS = 'keys';
const STORE_SIGNATURE = 'signature';

/**
 * The bytes of a ratchet store (our format, §4.3 leaves it to us): a msgpack
 * map of `keys`, the msgpack list of the 32-byte private keys newest first,
 * as bin, and `signature`, the identity's signature of those bytes.
 */
export async function sealRatchetStore(identity, privateKeys) {
  const keys = msgpack.encode(privateKeys);
  const signature = await identity.sign(keys);
  return msgpack.encode(new Map([[STORE_KEYS, keys], [STORE_SIGNATURE, signature]]));
}

/** The private keys in a ratchet store, newest first, or null when it cannot be read or its signature does not hold. */
export async function openRatchetStore(identity, bytes) {
  let outer;
  try {
    outer = msgpack.decode(bytes);
  } catch {
    return null;
  }
  if (!(outer instanceof Map)) return null;
  const keys = outer.get(STORE_KEYS);
  const signature = outer.get(STORE_SIGNATURE);
  if (!(keys instanceof Uint8Array) || !(signature instanceof Uint8Array)) return null;
  if (!(await identity.verify(keys, signature))) return null;
  let list;
  try {
    list = msgpack.decode(keys);
  } catch {
    return null;
  }
  if (!Array.isArray(list) || !list.every((k) => k instanceof Uint8Array && k.length === 32)) return null;
  return list;
}

/**
 * The ratchets of one of one's own destinations. `store` is the
 * application's storage for them: `{ load(): Promise<Uint8Array|null>,
 * save(bytes): Promise<void> }`; `load` gives null when nothing is stored yet.
 */
export class OwnRatchets {
  constructor(identity, store, log) {
    this.identity = identity;
    this.store = store;
    this.log = log;
    /** False when the store was refused: the destination goes on without ratchets. */
    this.enabled = false;
    /** X25519Pair, newest first. */
    this.keys = [];
    /** The time of the last rotation; not kept across page loads, so the first announce rotates. */
    this.lastRotation = null;
  }

  /** Reads the store. A store that cannot be read or does not check out is refused, and left as it is. */
  async load() {
    let bytes;
    try {
      bytes = await this.store.load();
    } catch (error) {
      this.log('error', 'the ratchet store could not be read; going on without ratchets', { error: String(error) });
      return false;
    }
    if (bytes === null || bytes === undefined) {
      this.enabled = true;
      return true;
    }
    const keys = await openRatchetStore(this.identity, bytes);
    if (!keys) {
      this.log('error', 'the ratchet store is refused: it cannot be read or its signature does not check out; going on without ratchets', {});
      return false;
    }
    this.keys = await Promise.all(keys.slice(0, RATCHETS_KEPT).map((k) => X25519Pair.fromPrivate(k)));
    this.enabled = true;
    return true;
  }

  /** The newest ratchet, or null. */
  newest() {
    return this.keys.length ? this.keys[0] : null;
  }

  /**
   * Rotates when due (§4.3): more than 1,800 seconds since the last
   * rotation, or none since the page loaded. A new ratchet that cannot be
   * stored is dropped and the time of the last rotation put back (Our rule).
   */
  async rotateIfDue(now, random) {
    if (!this.enabled) return false;
    if (this.lastRotation !== null && !(now - this.lastRotation > RATCHET_ROTATION_SECONDS)) return false;
    const fresh = await X25519Pair.fromPrivate(random(32));
    const next = [fresh, ...this.keys].slice(0, RATCHETS_KEPT);
    try {
      await this.store.save(await sealRatchetStore(this.identity, next.map((k) => k.privateKey)));
    } catch (error) {
      this.log('error', 'a new ratchet could not be stored; the rotation is undone and the next announce tries again', { error: String(error) });
      return false;
    }
    this.keys = next;
    this.lastRotation = now;
    return true;
  }
}
