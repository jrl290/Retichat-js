// SPDX-License-Identifier: MIT
// Copyright (c) 2026 jrl290
//
// A worker named for a version its code is not: it answers a tab with
// reload, and runs no session.
import { browser, tab, workerEval, wait } from './lib.mjs';
const [url, rfedNode] = process.argv.slice(2);
const { b, context } = await browser({ rfedNode });
try {
  const A = await tab(context, 'about:blank', 'A');
  await A.page.goto(new URL('/e2e/info', url).href);
  const answer = await A.page.evaluate(async (base) => {
    const w = new SharedWorker(new URL('lib/session_worker.js', base), { type: 'module', name: 'retichat-session not-this-version', extendedLifetime: true });
    return await new Promise((resolve) => {
      w.port.onmessage = (e) => resolve(e.data);
      w.port.start();
      w.port.postMessage({ hello: { version: 'not-this-version' } });
    });
  }, url);
  console.log('answer:', JSON.stringify(answer));
  console.log(answer?.reload?.reason === 'version' ? 'PASS a misnamed worker tells the tab to reload' : 'FAIL');
  const inside = await workerEval(b, `typeof RetichatSession`);
  console.log(JSON.stringify(inside), inside[0]?.value === 'undefined' ? 'PASS it runs no session' : 'FAIL it runs a session');
} finally {
  await b.close();
}
