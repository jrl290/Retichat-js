# The shared session (branch web-session)

LXMF_BEHAVIOUR.md §11.1: one shared worker runs the session, and every open
tab is a window onto it. It is built under today's interface, with §8.5's
time and Cancel added once the shared session worked.

## How it is built

- **One app.js, two places.** `lib/session_worker.js` is the site's SharedWorker
  and loads `app.js`, which runs the session there: Reticulum, the PHP node's
  interface, LXMF, the stores, the sends and the stamps. A tab loads the same
  `app.js` and draws. In a tab, RnsClient's actions are calls to the worker
  (`SessionViewBridge.CALLS`), what the page reads of RnsClient is a copy the
  worker keeps current (`SessionWorker.state()`, `SessionViewBridge.apply()`),
  and the session's events reach the page's listeners as before
  (`SESSION_EVENTS`). The worker runs only the calls a tab forwards
  (`SessionWorker.call`).
- **Storage.** `lib/kv_store.js` gives localStorage's interface over
  IndexedDB (`retichat_session`, store `kv`). The worker is its only writer.
  Each tab holds a copy, kept current over its one port, in order
  (`lib/session_link.js`). A store method a tab calls runs in the tab at once
  (quietly, for the page) and again in the worker (`run`), on the session's
  own data: a tab never sends raw writes that could put its older copy over
  newer data. `const localStorage = Session.storage` at the top of app.js
  puts every read and write of the file on it.
- **The move.** Once, the first time web-session opens a profile: every
  `retichat_` key is copied from the page's localStorage into IndexedDB.
  localStorage is never written or removed. A key already in IndexedDB is
  never written over. The stored keys are checked first, where they are kept
  now, and nothing is written when one does not open (§11.2,
  `storedKeysGate`).
- **Copy-once.** What an older client writes into localStorage after the move
  is not copied again, and what web-session writes is only in IndexedDB. So a
  rollback, then going forward again, needs a merge first; without one, each
  side misses what the other received meanwhile (the profile runs show it).
- **The worker's options.** Every tab makes it with the same URL, name and
  options, `extendedLifetime: true` included (`lib/session_boot.js`). The
  version is in its name (`retichat-session <version>`), not its URL.
- **Versions.** `lib/session_version.js` is filled by `git archive`
  (`export-subst` in `.gitattributes`): the commit time and hash. A checkout
  served as it is says `$Format:%ct.%h$` everywhere, which is one version, so
  that works too.
  - A tab joins only a worker of its own version, because the name carries it.
  - One session runs at a time (Web Lock `retichat-session`).
  - When workers of two versions meet (BroadcastChannel `retichat-session`), the one whose version the site no longer serves stops: it writes all it had, lets its locks go and tells its tabs to reload.
  - A worker whose code is not the version in its name runs no session and sends every tab that joins it to reload. That covers a deploy landing between a tab's load and its worker's start: without it, those tabs would reload and rejoin it for as long as it lived.
- **No shared workers** (or one that cannot start): the tab runs the session
  itself on the same storage, with today's one-active-tab lock and its "Use
  here". **No IndexedDB** (a private window that refuses it): the tab runs it
  on the page's localStorage, as before the move.
- **Today's one-active-tab lock.** The worker holds the identity's lock
  (`retichat:tab:<identity>`, lib/tab_lock.js) exactly as a tab of today's
  client does. So a tab of an older client and the worker never run one
  identity at once. Two registrations would knock each other out, as two tabs
  did before the lock. The worker's tabs show today's pop-ups ("Retichat is
  open in another tab", "Retichat was opened in another tab") as the worker
  says, and their "Use here" asks the worker. A tab that opens while the
  worker does not hold the lock makes it try again, as a new tab of today's
  client does. The rule says nothing about older clients' tabs, so this is
  today's behaviour, kept.
- **Messages drawn in every tab.** When the session stores a message (one
  sent from another tab, say), each tab draws the rows it does not show yet,
  as a new message's event does (`_drawStoredMessages`). It uses the
  composer's own `_syncOpenChatMessages`, which adds only missing rows.
- **The page's Content-Security-Policy, in the worker too.** A worker takes
  its policy from its own script's headers, not the page's. .htaccess sets
  the same policy on lib/session_worker.js as on index.html, so the worker,
  which makes all of the client's connections, stays behind the same wall,
  and a saved exchange the policy blocks is said as before.
- **For DevTools:** `RetichatSession` in the worker (chrome://inspect/#workers)
  holds the session's RnsClient, storage and DistroManager, as `RetichatTest`
  does in a tab.

## While a stamp is made: the time and Cancel (§8.5)

- Under the stamping mark, every tab shows the time and a Cancel button.
  The time is the average a stamp of its cost takes on this device (as the
  max stamp setting measures it) and, once its work has started, how long it
  has run, counting up as m:ss. They show from the start when the average is
  over 5 seconds, otherwise once the work has run 5 seconds. There is no
  countdown.
- The session keeps, for each message, the stamps it waits for (`_stampWaits`):
  their cost, the average once measured, and when the work started (lib/lxmf
  `stamp-started`, StampMaker `started`). The tabs get what to show
  (`stampShown`) with the session's state.
- The page has one interval, the announce timer, and an old guard
  (day_markers) keeps it that way. So the running time counts up, and the 5
  seconds pass, in style.css: animated integer properties and an animation
  delay, set from when the work started. The page draws the controls again
  only on the session's events.
- Cancel (`cancelStamp`) stops every stamp the message waits for, and any
  asked for it later (`_stampsCancelled`): a Group member whose envelope
  waited for its path, or a propagated fallback. Nothing that waited is sent,
  and the message says "Not sent: its stamp was cancelled" in every tab.
  - **A DM:** its direct send fails, saying so.
  - **Its propagated copy:** fails through `_propagationFailed`; a direct attempt still open may yet deliver it.
  - **A Group post:** each cancelled member's delivery is refused, so the post ends failed, and the members they were for are not sent it.
  - **A channel post:** its stamp's handle comes from `postStamp`'s `onMaking`.
- Deleting a conversation stops all of its stamps (`stopStampsFor`).
- `cancel.mjs` runs it in the browser: a DM's time and Cancel in two tabs, Cancel from the other tab, the 5-second reveal, and a channel post's (the rig started with `RFED_POST_COST=24`).

## Sends when the session ends (§11.1)

- A message still waiting for its stamp when the session ends (the browser
  closed) starts its stamp again at the next open, and is sent
  (`_dispatchQueued`; the restart run). It goes as the same message: the
  signer, name, time and ticket it was first packed with, so its hash is the
  one recorded then (the restart run checks the peer gets that hash).
  - Its Distro sent copy is owed once. A direct send owes it after the stamp, as always, so one cut off in its stamp had owed none yet.
  - A copy owed before the session stopped is marked (`sentCopyOwed`) and not owed again. A DM to a distro address owes its copy before its propagated copy's stamp.
  - The tests in distro_sent_sync run the real methods for both cases.
- With `extendedLifetime`, closing a tab, or reloading the only one, does not
  end the session in Chromium: the send goes on in the same worker.
- The session's writes reach IndexedDB a little behind (a batch per turn),
  where localStorage took each at once. A browser killed within milliseconds
  of a change can lose that change. A message whose "waiting for its stamp"
  was lost so comes back as "sending", and stays so, as today's sends with
  no proof do.
- **Unconfirmed** (James, 2026-11-30: "Mark it unconfirmed"; §11.1). As
  each connection starts, every send still "sending" in storage that this
  session did not make (`_liveSends`) is a stopped session's, and
  lib/unconfirmed.js decides it (`_decideStoppedSends`):
  - One that had not gone out yet carries on, as the same message: a DM
    queued again (resumed), a channel post published again, a Group post to
    the members it had not been sent to. So channel and Group posts left in
    the middle of their stamp now carry on too.
  - One that had gone out with no answer is unconfirmed (mark "?"): its
    bubble says that the session stopped before its delivery was confirmed,
    and offers Send again. Nothing sends it again by itself, and no timer
    decides it.
  - "Gone out" is marked just before the send is handed to the network:
    lib/lxmf's `going` event (a packet, a link packet or Resource, an upload)
    sets `wentOut` on a DM; a Group member's envelope goes from "packed" to
    "out"; a channel post gets `wentOut` and its bytes (`postWire`) just
    before its publish goes on rfed.link. So one that might have left is
    never sent again by itself. (A browser killed within milliseconds of the
    mark can lose it, as any write: then the send carries on, as the same
    message, which a recipient keeps once.)
  - Only a send marked as not gone out (`wentOut` false, set when it
    starts; a Group member "packed"; a DM whose stamp was being made)
    carries on. One kept before these marks, by the version now on
    selectiv, may have gone out: it is unconfirmed, never sent again by
    itself. So is a DM gone out and waiting for a later stamp.
  - A DM: its delivery-notification ticket is waited on again at every
    connection, so a notification that comes later marks it delivered (§9).
    Send again sends the same message (signer, name, time, ticket: the same
    hash), so a recipient that has it keeps one.
  - A Group post keeps the members it is for (`targets`) and, for each, its
    envelope's time and name state and where it got to (`sends`: "packed",
    "out", "confirmed", "failed", "unconfirmed"). Its status follows them
    (`groupPostStatus`). Send again goes to the unconfirmed members only,
    each the envelope it had (the same hash). A post kept before this (no
    `targets`) is unconfirmed for members not known, and Send again goes to
    the group's members as they are then.
  - A channel post is unconfirmed until the node's echo of it comes, in a
    push or a pull, which makes it "sent" as before. Send again publishes the
    same bytes, which a node that has it answers without storing again.
  - A tab that is taken over (no shared workers) lets go of its sends, so
    the tab that takes the session decides them, and so does this one should
    it take the session back.
  - Not changed: a reconnect within a session (`reconnect()`) leaves that
    session's sends as they were.

## Stamps in Chrome's shared worker

Chrome lets no shared worker start a worker of its own (`Worker` is undefined
there; Firefox allows it), so the session makes stamps on its own thread.
Until this branch, the search yielded on a timer every 4,096 tries. Chrome
stretches each such wait to 4 ms, which left it idle most of the time: about
40% of a core, and a cost-24 stamp took about 2.5 times its estimate. It now
works in slices of about 25 ms and yields through a message channel
(lib/lxmf/stamps.js): about 100% of a core. Today's page and the worker give
the same estimate on this Mac (0.6, 2.3 and 9 seconds for costs 20, 22 and
24).

## Runs in a real browser

The browser pane in the Claude app cannot run this. Its shared workers cannot
reach 127.0.0.1, and the tab falls back to running the session itself. The
runs use Playwright's headless Chromium against the local rig:

    node switch-tests/app-e2e/run.js           # the rig; prints the client's URL and the RFed node
    node switch-tests/app-e2e/session/runs.mjs <url> <rfed identity> all
    node switch-tests/app-e2e/session/restart.mjs <url> <rfed identity> 24
    node switch-tests/app-e2e/session/uiprobe.mjs <url> <rfed identity>
    node switch-tests/app-e2e/session/misnamed.mjs <url> <rfed identity>
    node switch-tests/app-e2e/session/unconfirmed.mjs <url> <rfed identity>
    node switch-tests/app-e2e/session/nocurves.mjs <url> <rfed identity>
    node switch-tests/app-e2e/session/cspcurves.mjs
    node switch-tests/app-e2e/session/profile.mjs <url> <rfed identity> <client folder> <name>

`PLAYWRIGHT_DIR` names a folder whose node_modules has Playwright (by default
`../test-harnesses/distro-pipeline`). The browser they start can reach only
127.0.0.1 and esm.sh (the import map's `buffer`): every other host name fails
to resolve, in its workers too. On 2026-11-30, before that block, a worker
that could not find config.json fell back to the default node, and two runs
registered throwaway identities at retichat.com for about 30 seconds each. The profile run's client folder is a
`git archive` of the build to upgrade from (main, web-stamps). The peer's
stamp cost is set before any client asks for its path: see the PHP node
finding below.

- `runs.mjs`:
  - two tabs on one session: one identity, one session, a send from one tab delivered in both;
  - closing a tab while its stamp is being made: the send goes on, and the other tab draws its stamping mark, then delivered;
  - reloading the only tab in the middle of a stamp: the same worker goes on;
  - a tab of a newer version opening: the older session stops, its tab reloads onto the newer one, and one session runs, with the same identity and messages.
- `restart.mjs`: the browser closes while a stamp is being made. At the next open the session starts again from storage, the stamp is made again, and the message is delivered once.
- `uiprobe.mjs`: the composer in a tab. Asked first, above the max stamp setting, with the time it takes here; drawn in both tabs; delivered; the answer drawn in both.
- `misnamed.mjs`: a worker whose code is not its named version sends the tab to reload and runs no session.
- `nocurves.mjs` (§11.2): WebCrypto refusing Ed25519 and X25519 in the pages (an init script) and in the shared worker (the rig serves a copy of the client whose lib/session_worker.js imports the refusal first: neither an init script nor the browser's request routing reaches a shared worker). A profile made with WebCrypto's curves opens on the library with the same identity and messages, and sends a DM (delivered), gets one, and posts to a channel; a new user makes an identity on the library and does the same. The tab and the worker each say the curves come from the library, which is fetched from lib/reticulum/vendor/.
- `cspcurves.mjs` (no rig): the same refusal, with .htaccess's Content-Security-Policy on index.html and lib/session_worker.js: the page and the worker each load the library under `script-src 'self'`, no script is refused, lib/too_old.js loads, and an identity is made on the library in the worker.
- `unconfirmed.mjs`: the browser closes while a DM to the stock peer, then a channel post, has gone out with no answer (the peer, then the RFed node, paused with SIGSTOP and always resumed). At the next open each is unconfirmed, says so, and is not sent again by itself (ten seconds on, the DM is still unconfirmed: its propagated copy would have gone after 5 s); Send again delivers the DM as the same message, which the peer keeps once, and the post as the same post.
- `csp.mjs` (no rig): the client served with .htaccess's Content-Security-Policy on index.html and lib/session_worker.js, its config.json naming an exchange the policy does not allow. The browser refuses the worker, and the page says so under the status dot, as today. With the policy on index.html alone, the worker connects anywhere: the header on the worker's script is what keeps the policy's wall (.htaccess).
- `profile.mjs`, from main (f550fce) and from web-stamps (8a54654):
  - upgrade with today's tab still open: web-session waits, and "Use here" moves the session across;
  - the same identity, contacts and messages;
  - localStorage byte for byte unchanged by web-session, measured from when today's tab has stopped and closed through a send and a receive in web-session (today's tab may still write its own records while it is open);
  - rollback while web-session's session runs: today's client waits, and "Use here" stops web-session's session;
  - forward again: what web-session had, and no second move.

## Open, small

- The session's one dialog, the Distro identity import prompt (and its
  error), goes to every open tab. A prompt answered in one tab stays up in
  the others; importing again from another sets the same key and registers
  again. Not yet: each tab closing it when one answers.

## For the deploy

- deploy.sh's boot gate serves the policy with index.html and listens for
  the page's `securitypolicyviolation` only. The worker's violations happen
  in the worker, so the gate would not see them. The page tests catch them
  with a report-only copy of the policy and `report-uri`; the gate could do
  the same. Not changed here.

## Found on the way, outside this branch

- **The rig's PHP node keeps a peer's first announce.** It answered path
  requests for the stock peer with the announce from when it first heard of it
  (cost 20). None of the peer's later announces, with other costs, reached it
  in the next 11 minutes, and rnsd's log shows none going out to the
  PostInterface. So a web client kept stamping at a cost the peer no longer
  asked. In one run the stock peer proved such a message, so the client showed
  it delivered, and the peer never reported it received. Today's client
  (web-stamps 8a54654) learns the same stale cost. Not investigated further.
