// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The Web Worker that makes a stamp (LXMF_BEHAVIOUR.md §8.3, §8.4), so the
// page stays responsive however long the work takes: the workblock of the
// material, then random 32 bytes until one meets the cost (§8.1). It takes
// one job at a time (lib/lxmf/stamp_maker.js); the page stops a job by
// ending the worker. It also measures how fast stamps are made here, for
// the estimate of how long one takes.

import { MESSAGE_STAMP_ROUNDS, findStamp, triesPerSecond, workblock } from './stamps.js';

self.onmessage = async ({ data }) => {
  const { id } = data;
  try {
    if (data.measure) {
      const started = performance.now();
      const block = await workblock(crypto.getRandomValues(new Uint8Array(32)), MESSAGE_STAMP_ROUNDS);
      const workblockSeconds = (performance.now() - started) / 1000;
      self.postMessage({ id, measured: { triesPerSecond: triesPerSecond(block, { ms: data.measure }), workblockSeconds } });
      return;
    }
    const block = await workblock(data.material, data.rounds);
    // No page to keep moving here, so no yields: ending the worker stops it.
    const stamp = await findStamp(block, data.cost, { yieldEvery: Infinity });
    self.postMessage({ id, stamp: Uint8Array.from(stamp) });
  } catch (error) {
    self.postMessage({ id, error: error?.message ?? String(error) });
  }
};
