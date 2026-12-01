// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// What becomes of a send whose session stopped before it was answered
// (LXMF_BEHAVIOUR.md §11.1, "Unconfirmed", James 2026-11-30: "Mark it
// unconfirmed"). The next session decides each send it did not make itself,
// from storage, as it starts:
//
// - A send that had not gone out yet (its packet, its Resource or its upload
//   never handed to the network) carries on, as the same message.
// - A send that had gone out with no answer yet is unconfirmed. It is not
//   sent again, and no longer shows as being sent. Nothing sends it again by
//   itself: the user can, and no timer decides any of it.
//   - A direct message says that the session stopped before its delivery
//     was confirmed. A delivery notification that comes later still marks it
//     delivered (§9). Sent again, it is the same message, with the same hash.
//   - A Group post: the members whose envelopes had gone out with no answer
//     count as unconfirmed, and the post says so. Sent again, it goes to
//     those members alone, each the envelope it had, with the same hash.
//   - A channel post is decided by the node's echo of it (RFed.md §4.3):
//     when the echo comes, in a push or a pull, it shows as sent; until then
//     it is unconfirmed. Sent again, it is the same post, which a node that
//     has it already answers without storing or fanning out again (§4.2).
//
// Each function takes a stored record and gives the fields to change on it,
// or null when it is left as it is. A send is marked as not gone out when it
// starts (`wentOut` false on a message or a channel post; a Group member's
// `state` 'packed'), and as gone out just before it is handed to the network
// (`wentOut` true; 'out'). Only one marked as not gone out carries on: one
// kept before these marks (an earlier version of the client) may have gone
// out, so it is unconfirmed, and nothing that might have left is sent again
// by itself. A message whose stamp was being made had not gone out.

export const UNCONFIRMED = 'unconfirmed';

/** A direct message of a stopped session, at the next open. */
export function directMessageAtOpen(record) {
  if (record?.dir !== 'out') return null;
  // Gone out already, and waiting for a stamp of a later way (its copy):
  // not sent again by itself either.
  if (record.status === 'queued' && record.waitFor === 'stamp' && record.wentOut === true) return { status: UNCONFIRMED, waitFor: null, stamping: false };
  if (record.status !== 'sending') return null;
  const neverLeft = record.wentOut === false || (record.stamping === true && record.wentOut !== true);
  // Never left: it carries on, as the same message (_dispatchQueued).
  if (neverLeft) return { status: 'queued', waitFor: 'init', stamping: false, resumed: true };
  return { status: UNCONFIRMED, waitFor: null, stamping: false };
}

/**
 * A Group post's status from what each of its members' envelopes came to
 * (`sends[member].state`): 'confirmed' (delivered, directly or through the
 * propagation node), 'failed' (not sent to them, saying why), 'unconfirmed',
 * or, while it is on its way, 'packed' or 'out'. A member with no entry has
 * not been sent it yet.
 */
export function groupPostStatus(targets, sends = {}) {
  const states = targets.map((member) => sends[member]?.state);
  if (states.some((state) => state === undefined || state === 'packed' || state === 'out')) return 'sending';
  if (states.includes(UNCONFIRMED)) return UNCONFIRMED;
  if (states.includes('failed')) return 'failed';
  return 'sent';
}

/** The members of a Group post whose envelopes are unconfirmed. */
export function unconfirmedMembers(record) {
  return (record?.targets ?? []).filter((member) => record.sends?.[member]?.state === UNCONFIRMED);
}

/**
 * A Group post of a stopped session, at the next open. Its members whose
 * envelopes had gone out are unconfirmed; those not sent it yet carry on
 * (`status` 'queued', `waitFor` 'init': _dispatchQueued sends to them). A
 * post kept before its members were (no `targets`) is unconfirmed for every
 * member it was for, which is not known: `targets` null, and sending it
 * again goes to the group's members as they are then.
 */
export function groupPostAtOpen(record) {
  if (record?.dir !== 'out' || record.status !== 'sending') return null;
  if (!Array.isArray(record.targets)) return { status: UNCONFIRMED, waitFor: null };
  const sends = { ...(record.sends ?? {}) };
  let toGo = 0;
  for (const member of record.targets) {
    const send = sends[member];
    if (send?.state === 'out') sends[member] = { ...send, state: UNCONFIRMED };
    else if (!send || send.state === 'packed') toGo += 1;
  }
  if (toGo) return { status: 'queued', waitFor: 'init', sends };
  return { status: groupPostStatus(record.targets, sends), waitFor: null, sends };
}

/** A channel post of a stopped session, at the next open. */
export function channelPostAtOpen(record) {
  if (record?.dir !== 'out' || record.status !== 'sending') return null;
  // Never left: it carries on (_dispatchQueued publishes it).
  if (record.wentOut === false) return { status: 'queued', waitFor: 'init' };
  return { status: UNCONFIRMED };
}

/** What an unconfirmed send says, in its bubble. */
export function unconfirmedText(record, kind) {
  if (kind === 'group') {
    const members = unconfirmedMembers(record).length;
    if (!Array.isArray(record?.targets)) return 'Not confirmed: the session stopped before its delivery was confirmed.';
    const of = record.targets.length;
    return `Not confirmed for ${members} of ${of} member${of === 1 ? '' : 's'}: the session stopped before ${members === 1 ? 'its delivery to them' : 'their delivery'} was confirmed.`;
  }
  if (kind === 'channel') return 'Not confirmed: the session stopped before the node confirmed it. It shows as sent when the node hands it back.';
  return 'Not confirmed: the session stopped before its delivery was confirmed.';
}
