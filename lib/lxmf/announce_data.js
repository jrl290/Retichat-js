// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The app data of LXMF announces (LXMF_BEHAVIOUR.md §4): a delivery
// address's, as the web client writes it and as a stock sender reads it, and
// a propagation node's.

import { utf8 } from '../reticulum/bytes.js';
import * as msgpack from '../reticulum/msgpack.js';

/** RFed's mark of a Distro Address in element 2 (RFed SPEC §17.10). */
export const DISTRO_MARK = 0xd0;
/** In element 2: the address can take compressed Resources. */
export const SUPPORTS_COMPRESSION = 0x00;

function nameOrNil(name) {
  if (name === null || name === undefined || name === '') return null;
  return name instanceof Uint8Array ? name : utf8(String(name));
}

/**
 * The web client's delivery announce (§4.1, Our rules): `[name or nil, nil,
 * []]`, every time. `name` is the user's Announce Display Name, empty by
 * default; element 2 is always an array without 0, so no stock sender
 * compresses for the web client.
 */
export function deliveryAppData(name = null) {
  return msgpack.encode([nameOrNil(name), null, []]);
}

/** A Distro Address's announce (§4.1): `[name or nil, nil, [0xD0]]`. */
export function distroAppData(name = null) {
  return msgpack.encode([nameOrNil(name), null, [DISTRO_MARK]]);
}

const isArray = Array.isArray;
const isNumber = (v) => typeof v === 'number' || typeof v === 'bigint';

/**
 * What a delivery announce's app data says, read as a stock sender reads it
 * (§4.1): `{ displayName, stampCost, compression, distro }`. `compression`
 * is whether a stock sender compresses for the address; `distro` whether
 * element 2 holds RFed's mark.
 */
export function readDeliveryAppData(appData) {
  const out = { displayName: null, stampCost: null, compression: true, distro: false };
  if (!appData || appData.length === 0) return out;
  let value;
  try {
    value = msgpack.decode(appData);
  } catch {
    value = undefined;
  }
  if (!isArray(value)) {
    // The old form: the app data is the name itself.
    out.displayName = cleanName(appData);
    return out;
  }
  if (value[0] instanceof Uint8Array) out.displayName = cleanName(value[0]);
  else if (typeof value[0] === 'string') out.displayName = cleanName(utf8(value[0]));
  if (isNumber(value[1])) out.stampCost = Number(value[1]);
  if (value.length >= 3 && isArray(value[2])) {
    out.compression = value[2].some((v) => isNumber(v) && Number(v) === SUPPORTS_COMPRESSION);
    out.distro = value[2].some((v) => isNumber(v) && Number(v) === DISTRO_MARK);
  }
  return out;
}

// The name as UTF-8, any NUL removed, the ends trimmed; null when empty.
function cleanName(bytes) {
  const text = new TextDecoder().decode(bytes).replace(/\0/g, '').trim();
  return text === '' ? null : text;
}

/**
 * A propagation node's announce data (§4.2). Gives null unless it is valid
 * as stock LXMF takes it: at least seven elements; 1, 3 and 4 numbers; 2 a
 * bool; 5 an array whose first three elements are numbers; 6 a map.
 */
export function readPropagationAppData(appData) {
  let value;
  try {
    value = msgpack.decode(appData);
  } catch {
    return null;
  }
  if (!isArray(value) || value.length < 7) return null;
  const [, nodeTime, enabled, transferLimit, syncLimit, costs, metadata] = value;
  if (!isNumber(nodeTime) || !isNumber(transferLimit) || !isNumber(syncLimit)) return null;
  if (typeof enabled !== 'boolean') return null;
  if (!isArray(costs) || costs.length < 3 || !costs.slice(0, 3).every(isNumber)) return null;
  if (!(metadata instanceof Map)) return null;
  const name = metadata.get(1);
  return {
    nodeTime: Number(nodeTime),
    enabled,
    transferLimitKb: Number(transferLimit),
    syncLimitKb: Number(syncLimit),
    stampCost: Number(costs[0]),
    flexibility: Number(costs[1]),
    peeringCost: Number(costs[2]),
    name: name instanceof Uint8Array ? new TextDecoder().decode(name) : null,
  };
}
