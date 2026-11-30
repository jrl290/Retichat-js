// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// RFed Channels, the web client's side: the Channel identity a name gives,
// a post packed for sending and read on arrival, and a post's stamp
// (RFed/spec/Channel.md "Reticulum Destinations", "Wire Format — Channel
// Message"; RFed.md §4.2). On lib/reticulum's Identity and lib/lxmf, so
// everything that hashes with a key or encrypts is asynchronous.
//
// A post on the wire: the channel hash (the Channel identity's hash, 16
// bytes), then, encrypted to the Channel identity, "RTID", the poster's
// 64-byte public key, and the packed LXMF message without its destination
// hash. That message is addressed to, and signed over, the Channel's
// `lxmf.delivery` address, which never goes on the wire: each receiver
// works it out from the name.

import { Buffer } from "./buffer_global.js";
import { Identity } from './reticulum/identity.js';
import { concat, equal, toHex, utf8 } from './reticulum/bytes.js';
import { sha256 as webSha256, systemRandom } from './reticulum/crypto.js';
import { addressOf, destinationHash, sha256 } from './hashes.js';
import { packMessage, readMessage } from './lxmf/message.js';
import { PayloadRefused } from './lxmf/payload.js';
import { findStamp, workblock } from './lxmf/stamps.js';
import { isRefusal, refuseAsPython } from './msgpack_keys.js';
import { ABSENT, applyToFields, decodePayload } from './display_name.js';

/** "RTID", the start of a post's plaintext. */
const RTID_MAGIC = utf8('RTID');
/** The magic and the poster's public key. */
const PRELUDE_LEN = 4 + 64;
/** The rounds of a post's stamp workblock (RFed.md §4.2). */
const STAMP_EXPAND_ROUNDS = 16;

const identities = new Map(); // name -> Promise<{ identity, hash }>

/**
 * The Channel identity of `name`: from the seed SHA-256(name), used as both
 * its X25519 and its Ed25519 private key (Channel.md). Gives `{ identity,
 * hash }`, the hash being the channel hash (a Buffer of 16), the key RFed
 * keeps a channel under.
 */
export function channelIdentity(name) {
  if (!identities.has(name)) {
    const seed = sha256(utf8(name));
    identities.set(
      name,
      Identity.fromPrivateKey(concat(seed, seed)).then((identity) => ({ identity, hash: Buffer.from(identity.hash) })),
    );
  }
  return identities.get(name);
}

/** The channel hash of `name` (a Buffer of 16). */
export async function channelHash(name) {
  return (await channelIdentity(name)).hash;
}

/** The Channel's `lxmf.delivery` address (a Buffer of 16): what a post is addressed to and signed over. */
export async function channelDeliveryHash(name) {
  const { identity } = await channelIdentity(name);
  return Buffer.from(destinationHash('lxmf.delivery', identity.hash));
}

/**
 * Packs a post for `/channel/publish`. `senderIdentity` (a lib/reticulum
 * Identity with its private key) posts it; `displayName` is the post's
 * Channel Display Name state (display_name.js ABSENT, CLEAR or nameState):
 * ABSENT leaves the fields map empty, otherwise it holds only the Retichat
 * field with the name as key 0. `timestampMs` is the post's LXMF time,
 * which with its source is the post's identity. Gives `{ wire, tsMs }`, the
 * post's bytes (a Buffer) and its time.
 */
export async function channelLxmPack(name, senderIdentity, content, displayName = ABSENT, timestampMs = Date.now()) {
  const { identity: channel, hash } = await channelIdentity(name);
  const message = await packMessage({
    source: senderIdentity,
    destinationHash: await channelDeliveryHash(name),
    sourceHash: addressOf(senderIdentity.publicKey, 'lxmf.delivery'),
    timestamp: timestampMs / 1000,
    title: new Uint8Array(0),
    content: utf8(String(content ?? '')),
    fields: applyToFields(new Map(), displayName),
  });
  const plaintext = concat(RTID_MAGIC, senderIdentity.publicKey, message.withoutDestination);
  const encrypted = await channel.encrypt(plaintext);
  return { wire: Buffer.from(concat(hash, encrypted)), tsMs: timestampMs };
}

/** What channelLxmUnpack gives for a post refused whole; its one line is already said. */
export const CHANNEL_POST_REFUSED = Object.freeze({ refused: true });

/**
 * Reads a post that arrived for the channel `name` (`data`: the channel
 * hash, then the encrypted rest). In order:
 * - it must open with the Channel identity and start with "RTID";
 * - key binding (DISPLAY_NAMES.md §2.3): the poster's key must give the
 *   source hash the post claims as its `lxmf.delivery` address, before the
 *   key is used or handed on;
 * - the poster's signature must verify, over the Channel's `lxmf.delivery`
 *   address, the source hash and the payload;
 * - a payload Python LXMF refuses whole (a repeated or unhashable key, or
 *   nesting past 493) is refused, with one log line: CHANNEL_POST_REFUSED.
 * Gives `{ sourceHash, tsMs, content, title, fields, senderPubKey,
 * signatureValidated: true, displayName }`, CHANNEL_POST_REFUSED, or null.
 * `fields` are keyed as the phones key them; `displayName` is the post's
 * name state (display_name.js decodePayload), given only because the
 * binding and the signature passed.
 */
export async function channelLxmUnpack(name, data) {
  if (!(data instanceof Uint8Array) || data.length < 16 + 32) {
    console.warn('[channel] data too short for unpack');
    return null;
  }
  const { identity: channel } = await channelIdentity(name);
  const opened = await channel.decrypt(data.subarray(16));
  if (!opened) {
    console.warn('[channel] the post does not open with the Channel identity');
    return null;
  }
  const plaintext = opened.plaintext;
  if (plaintext.length < PRELUDE_LEN || !equal(plaintext.subarray(0, 4), RTID_MAGIC)) {
    console.warn('[channel] missing RTID prelude — incompatible sender');
    return null;
  }
  const senderPubKey = plaintext.slice(4, PRELUDE_LEN);
  const tail = plaintext.subarray(PRELUDE_LEN);
  if (tail.length < 16 + 64 + 4) {
    console.warn('[channel] LXMF tail too short');
    return null;
  }
  const sourceHash = tail.slice(0, 16);
  const signature = tail.slice(16, 80);
  const payload = tail.subarray(80);
  if (!equal(addressOf(senderPubKey, 'lxmf.delivery'), sourceHash)) {
    console.warn(`[channel] prelude key does not produce the claimed source ${toHex(sourceHash)} — post rejected (key binding, DISPLAY_NAMES.md §2.3)`);
    return null;
  }
  const destination = await channelDeliveryHash(name);
  const hashed = concat(destination, sourceHash, payload);
  const sender = await Identity.fromPublicKey(senderPubKey);
  let valid = false;
  try {
    valid = await sender.verify(concat(hashed, await webSha256(hashed)), signature);
  } catch (error) {
    console.warn('[channel] signature verification error:', error.message);
  }
  if (!valid) {
    console.warn('[channel] signature invalid');
    return null;
  }
  try {
    refuseAsPython(payload, `channel post from ${toHex(sourceHash).slice(0, 12)} on #${name}`);
  } catch (error) {
    if (isRefusal(error)) return CHANNEL_POST_REFUSED;
    throw error;
  }
  let message;
  try {
    message = await readMessage(concat(destination, sourceHash, signature, payload));
  } catch (error) {
    if (error instanceof PayloadRefused) return CHANNEL_POST_REFUSED;
    throw error;
  }
  if (!message) {
    console.warn('[channel] bad payload shape');
    return null;
  }
  const decoder = new TextDecoder();
  return {
    sourceHash: Buffer.from(sourceHash),
    tsMs: Math.round(Number(message.timestamp) * 1000),
    content: decoder.decode(message.content),
    title: decoder.decode(message.title),
    fields: message.fields,
    senderPubKey: Buffer.from(senderPubKey),
    signatureValidated: true,
    displayName: decodePayload(payload),
  };
}

/**
 * A post's stamp at `cost` (RFed.md §4.2): LXMF's workblock over
 * SHA-256(`material`) with 16 rounds, `material` being the channel hash
 * then the post. Gives a Buffer of 32, or null when there is nothing to
 * find. Made by `maker` when one is given (a lib/lxmf StampMaker: in a Web
 * Worker where there is one, one stamp at a time), which hands
 * `onMaking` its `{ done, started, cancel }` (LXMF_BEHAVIOUR.md §8.5: when
 * its work starts, and a way to stop it); otherwise here, the search
 * yielding as it goes.
 */
export async function channelComputeStamp(material, cost, { random = systemRandom, maker = null, onMaking = null } = {}) {
  if (!(cost > 0)) return null;
  if (maker) {
    const making = maker.make(sha256(material), cost, STAMP_EXPAND_ROUNDS);
    onMaking?.(making);
    return Buffer.from(await making.done);
  }
  const block = await workblock(sha256(material), STAMP_EXPAND_ROUNDS);
  return Buffer.from(await findStamp(block, cost, { random }));
}

