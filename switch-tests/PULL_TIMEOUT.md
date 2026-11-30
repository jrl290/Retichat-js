# Opening a channel on selectiv: "no response to /channel/pull within 19.09 s"

James saw this on selectiv with the shared-session build (2026-11-30). This note is
what the rig shows, and what the client now logs. No behaviour has changed.

**Update, the same day:** James sees the same failure on retichat.com, which
runs the old client, and in the iOS app. So it isn't the new client's: it is
on the home node's side or on the way there, and the coordinator is following
it there. The reproduction stopped at that, and the logging below stays.

## What the rig shows

The rig (switch-tests/app-e2e/run.js) now takes two options:
- `PHP_MAX_PACKET_BYTES=512`, as the live nodes set it.
- `PHP_RELAY=1`, a second PHP node in front, which the browser uses and which
  relays through the first; only the first has the gateway rnsd. That is
  selectiv relaying through retichat.com.

The RFed node is version 3, run as a black box.

- **It doesn't fail there.** Every run opened its channels with every post:
  - the new client, web-stamps' client and main's client;
  - 12, 40 and 70 queued posts, and two big channels at once;
  - answers from 298 bytes to 22,100 bytes, all sent as Resources, even the small ones.

  The reader subscribes, goes away, the posts are made, and it comes back and
  opens the channel. A pull gives only what the node queued for that device,
  so posts made before it subscribed never come.
- **The answer can wait behind other transfers.** The node sends one Resource
  at a time on a link, so a pull whose answer is a Resource waits behind the
  transfers already running: the pages of the channels the hello listed, pulled
  as the session starts. On the rig a 298-byte answer came 10.2 to 22.6 seconds
  after its request, behind one or two pages of 11 to 22 KB.
- **The limit is close to that.** The client waits 6 round trips plus 11.25 s:
  19.09 s at selectiv's round trip of 1.3 s. 22.6 s would have failed there.
  James opened the channel just after his session started, while /backup,
  /distro/register, /distro/announce, two subscribes and a DM's Distro Sync had
  just run. Two real PHP hops carry a page more slowly than the rig does.
  **This is the likely cause.**
- **The timeout alone doesn't prove the node got the request.** For a request
  sent as a packet, the wait starts when the packet is handed to the
  interface, not on a proof from the node.
- **Size is not the cause.** The client never signals an MTU, so its links stay
  at 500 bytes. The gateway's PostInterface drops a packet over the node's 512
  itself, with a warning ("Dropped an outgoing packet of 515 bytes, more than
  the node's max_packet_bytes of 512"). The rest of that batch arrives.

## What the client logs now (lib/reticulum)

- **A request that times out** says, in a warning beside its failure:
  - whether its packet was taken by the PHP node, and when;
  - every packet that arrived on its link while it waited;
  - how many other packets reached the browser meanwhile.

  "Nothing on the link, 40 other packets" means the answer never came this far.
  "Nothing at all" means the browser's exchange itself stopped. The error's own
  message is unchanged.
- **Each Resource advertisement that arrives while a request waits** is logged
  with what became of it: taken, refused and why, or ignored and why. For
  example: "a Resource advertisement on link …: 22100 bytes in 1 segment(s),
  flags encrypted, response, for the request …: taken, as the response to the
  request for /channel/pull".
- **A late response or advertisement** is logged with the request it answered
  and how and when that request ended, e.g. "… which failed (timeout) 3.0 s
  before: ignored".
- **A link packet that can't be opened** while a request waits is a warning.

Tests: switch-tests/link_waits.test.js.

## A fix to decide on (not made)

**The wait.** A waiting request's time shouldn't run out while the node is
visibly busy on the same link, sending another Resource whose parts keep
arriving. It could start its wait again each time another transfer on the link
completes, as it already does between the segments of a split response.

That follows the event, with no new timer, and keeps the §1 rule for bulk
transfers: progress is what's measured.

**Late answers.** A late response Resource is ignored, not refused, so the node
advertises it again a few times. Refusing it would stop that.

## Found on the way

- **A stock sender's longest messages never reach a web client.** Behind the
  live 512-byte PHP nodes, a stock LXMF opportunistic message of 288 to 295
  bytes of content arrives as a 515-byte packet, and the gateway drops it. The
  PHP node's default is 516 for that reason, but the live configs set 512.
- **A misleading log line.** "RFed hello: #… pulled 8 pages, more is queued" is
  logged when a pull of that channel is already running: the hello's loop
  returns at once 8 times. No extra requests go, but the line is misleading.
- **A long post's upload failed once.** Its publish goes as an upload, and while
  the poster published many posts in a row on the rig, one failed with "the
  request could not be delivered: no request for parts came". Not
  investigated.
