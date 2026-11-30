// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// The Web Worker that makes a message stamp (LXMF_BEHAVIOUR.md §8.4), so the
// page stays responsive however long the work takes: the workblock of the
// material, then random 32 bytes until one meets the cost (§8.1). It takes
// one job at a time (lib/lxmf/stamp_maker.js); the page stops a job by
// ending the worker.

import { findStamp, workblock } from './stamps.js';

self.onmessage = async ({ data }) => {
  const { id, material, cost, rounds } = data;
  try {
    const block = await workblock(material, rounds);
    // No page to keep moving here, so no yields: ending the worker stops it.
    const stamp = await findStamp(block, cost, { yieldEvery: Infinity });
    self.postMessage({ id, stamp: Uint8Array.from(stamp) });
  } catch (error) {
    self.postMessage({ id, error: error?.message ?? String(error) });
  }
};
