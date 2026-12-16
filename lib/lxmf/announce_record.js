// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// When the web client announces (LXMF_BEHAVIOUR.md §4.1): the record of its
// last announce, whether the next one is due, and whether the limit lets it
// go. An announce here is `{ destination, interfaceId, appData, stamped }`:
// the hash of the address and the app data, both in hex, the id the PHP node
// gave the exchange, and whether it carries a network stamp. Times are in
// seconds, from the caller's clock.

/** Our rule (§4.1): an announce is due 65 minutes after the last one, if nothing made one due before. */
export const ANNOUNCE_AGAIN_SECONDS = 65 * 60;
/** Our rule (§4.1): how many announces with a network stamp may go out in a row, each less than 65 minutes after the one before. */
export const ANNOUNCES_IN_A_ROW = 6;

export class AnnounceRecord {
  /** `store` is `{ get(key), set(key, value) }`, async, kept across reloads. */
  constructor(store, key) {
    this.store = store;
    this.key = key;
    // The last announce, with the time it went out (`at`), and for the limit
    // when the last one with a stamp did (`stampedAt`, 0 before the first)
    // and how many of those are in the row (`inRow`). Its `interfaceId` is
    // null until the PHP node is known to have taken it.
    this.last = null;
    // Whether the interface has the last announce and has yet to say what
    // became of it. Not kept: a page loaded again never hears.
    this.onItsWay = false;
  }

  async load() {
    this.last = (await this.store.get(this.key)) || null;
  }

  /**
   * Looks, at `now`, at the announce the web client would make. Gives
   * `{ why, wait }`: why it is due, or null when it is not, and how many
   * seconds the limit still holds it back (0 when it may go).
   */
  async look(announce, now) {
    const { last } = this;
    if (!last || last.destination !== announce.destination) return { why: 'the first of this address', wait: 0 };
    if (last.at > now || last.stampedAt > now) {
      // The clock was set back. Kept as now, so that the 65 minutes run from
      // here, and not again from each load of the page.
      last.at = Math.min(last.at, now);
      last.stampedAt = Math.min(last.stampedAt, now);
      await this._save();
    }
    let why = null;
    if (last.interfaceId !== announce.interfaceId && !this.onItsWay) why = 'none on this interface id';
    else if (last.appData !== announce.appData) why = 'new app data';
    else if (announce.stamped && !last.stamped) why = 'the first with a network stamp';
    else if (now - last.at >= ANNOUNCE_AGAIN_SECONDS) why = '65 minutes after the last';
    const full = announce.stamped && last.inRow >= ANNOUNCES_IN_A_ROW;
    return { why, wait: full ? Math.max(0, ANNOUNCE_AGAIN_SECONDS - (now - last.stampedAt)) : 0 };
  }

  /** The interface has `announce` since `now`: it counts, and is the record from here on. */
  async went(announce, now) {
    let { stampedAt, inRow } = this.last?.destination === announce.destination ? this.last : { stampedAt: 0, inRow: 0 };
    if (announce.stamped) {
      inRow = now - stampedAt < ANNOUNCE_AGAIN_SECONDS ? inRow + 1 : 1;
      stampedAt = now;
    }
    this.last = Object.assign(announce, { interfaceId: null, at: now, stampedAt, inRow });
    this.onItsWay = true;
    await this._save();
  }

  /** The interface reported that the PHP node took `announce`, in an exchange on `interfaceId` (R§5.7). */
  async carried(announce, interfaceId) {
    if (this.last !== announce) return; // another went out since
    announce.interfaceId = interfaceId;
    this.onItsWay = false;
    await this._save();
  }

  /** The interface reported `announce` lost (R§5.7): the PHP node may not have it, so the next look finds one due. It stays in the count. */
  lost(announce) {
    if (this.last === announce) this.onItsWay = false;
  }

  _save() {
    return this.store.set(this.key, this.last);
  }
}
