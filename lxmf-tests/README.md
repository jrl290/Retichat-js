# The web client's LXMF code (lib/lxmf/)

Written from `LXMF_BEHAVIOUR.md` (§ numbers below are its sections) on the
browser's Reticulum library in `lib/reticulum/`. ES modules on WebCrypto; no
build step. Import from `lib/lxmf/index.js`. This note, the questions
(`LXMF_QUESTIONS.md`) and the provenance (`PROVENANCE.md`) sit here beside
the tests, so that `deploy.sh`, which ships `lib/`, never ships them.

```js
import { Endpoint, Identity } from '../reticulum/index.js';
import { PostInterface } from '../post/post_interface.js';
import { LxmfClient } from './index.js';

const endpoint = new Endpoint();
const iface = new PostInterface({ url, identity });
endpoint.attach(iface);
const lxmf = new LxmfClient({ endpoint, identity, store, filter, accept });
await lxmf.start();                 // the user's lxmf.delivery, with ratchets
lxmf.announceWith(iface);           // looks on each registration, then every 300 s while up
iface.start();

lxmf.on('message', ({ message, validity, method }) => { /* message.text, message.fields */ });
const message = await lxmf.compose({ to: contactAddress, content: 'Hello' });
const outgoing = lxmf.send(message);            // the web client's plan (§6.4, §6.3)
outgoing.on('delivered', (how) => { /* 'opportunistic', 'direct' or 'notification' */ });

await lxmf.setPropagationNode(rfedNodeAddress);  // its lxmf.propagation
await lxmf.fetch();                               // /get, the web client's way (§7.5)
```

## LxmfClient

Options: `endpoint`, `identity` (with its private key), `store` (`{ get(key),
set(key, value) }`, async, kept across reloads: the seen hashes, the
transient ids held, the tickets, the node's costs, the ratchets, the record
of the last announce), `filter`
(the privacy filter of §7.4, asked first with `{ source, sourceHex, method,
peekFields }`: 'source' keeps the source, 'group' lets a Group message in,
false drops the message unread and unproved), `accept` (`({ message,
validity, method, kept })`: false refuses a message before its proof),
`displayName` (the Announce Display Name; empty by default).

| Member | What it does |
|---|---|
| `start()` | Adds `lxmf.delivery` (ratchets; links taken; message Resources up to 1,000,000 bytes, §7.2) and loads what is kept. |
| `announceIfDue(postInterface)` | Announces `[name or nil, nil, []]` on the endpoint's PostInterface when an announce is due and the limit lets it go (§4.1). Gives the bytes sent, or null. The application calls it when the network stamp is made. |
| `announceWith(postInterface)` | Calls `announceIfDue` on each registration and every 300 s while up. The interface has to report the packets its node took (`sink.carried`, as the PostInterface does): a page that never hears it announces again each time it is loaded. |
| `announce()` | Announces, due or not. It counts in the record as any other. |
| `compose({ to, content, title, fields, notify, timestamp })` | A Message; with `notify` (the default) field 0c carries a new delivery-notification ticket (§9). |
| `send(message, { method, unreachable })` | An `OutgoingMessage`. `method`: 'auto' (the default: opportunistic up to 295 bytes of content, otherwise direct; a propagated copy at once on failure or after 5 s without proof, 1 s with `unreachable`, counting only time without progress while a direct Resource moves; a Distro Address only through the node), 'opportunistic', 'direct' or 'propagated'. What goes opportunistically or directly needs a route first (§6.4): with no announce of the recipient in the last 60 minutes and no link to it up, its path is asked for, and the message goes when its announce comes, or that attempt fails 'no-route' after 15 s. |
| `setPropagationNode(hash)` | The node the client uploads to and fetches from; its announce sets the stamp cost (§8.3). |
| `fetch()` | `/get`: the list, one message at a time, held ones skipped, one purge at the end (§7.5). |
| `servePushes(link, { distro })` | Answers the RFed node's pushes on the RFed link, requests to `/lxmf/delivery` (§7.5): `[true]` when held, `[false, "failed"]` when unreadable or for another address, `[false, "invalid"]` for data that is not a bin of more than 16 bytes. `distro` (`{ hash, handle(data) }`) takes the Distro's pushes. `answerPush(data, { distro })` is the answer alone. |
| `receivePropagated(data)` | A pushed LXMF data, taken as a fetched message. Gives what became of it: 'held already', 'kept', 'notification', 'seen', 'filtered', 'refused', 'unreadable' or 'not ours'; all but the last two note its transient id as held. |
| `ticketFor(source)` | The ticket remembered for a source (§8.2). |
| `idle()` | Settles once nothing the client started is in flight (tests). |

Events: `message` (`{ message, validity, method, transientId }`; `validity`
is 'validated', 'invalid' or 'source unknown'), `notification` (a delivery
notification, never a message), `node` (the node's announced costs), `peer`
(another delivery address announced: `{ hash, hashHex, displayName,
stockDisplayName, stampCost, distro }`, its name as the web client reads it
and as stock LXMF does, §4.1).

`OutgoingMessage`: `state` (queued, also while it waits for a route, sending,
sent, delivered, failed),
`methods`, `delivered` (a promise), `deliveredBy`, `transientId`,
`resource` (while it goes directly as a Resource), events `sent` (the node
took the propagated copy), `delivered`, `failed`, `progress` (a step of a
direct Resource, `{ sent, total }` in parts).

## The codecs

`packMessage`, `readMessage`, `validityOf` (§5); `deliveryAppData`,
`distroAppData`, `readDeliveryAppData(appData, { address })` (gives
`displayName`, the web client's reading, and `stockDisplayName`, stock's;
with `address` its own old ending comes off), `readPropagationAppData` (§4);
`AnnounceRecord(store, key)`, which keeps the record of the last announce and
says whether the next is due and how long the limit holds it back (§4.1);
`workblock`, `stampValue`, `findStamp`, `ticketStamp` (§8); `lxmfData`,
`transientIdOf`, `stampCostFor`, `propagationStamp`, `packUpload`,
`openLxmfData` (§6.3, §7.3); `checkPayload` (§2's refusals; gives the
depth of the deepest value); the field
helpers of §9 in `fields.js`.

## Tests

From the repository root:

| Command | What it runs |
|---|---|
| `node --test --test-force-exit lxmf-tests/*.test.js` | the vectors, byte for byte, and the rules they do not pin |
| `node lxmf-tests/e2e/run.js` | the end-to-end run: a local PHP node (`php -S`, SQLite), stock `rnsd` with `PostInterface`, a stock LXMF peer and a stock `lxmd` propagation node, each in its own folder; `RETICULUM_POST` (a Reticulum-post checkout, for `php/src` and `PostInterface.py`), `RETICULUM_VENV`, `PHP_BINARY` and `E2E_DIR` set where they are |
| `node lxmf-tests/e2e/run.js --browser` | the same, with the scenario in a browser page whose address it prints |

The end-to-end run uses the RNS and LXMF of `RETICULUM_VENV`, and says which
those are. Every check passes with RNS 1.5.2 and LXMF 1.1.1. With RNS 1.6.2
and LXMF 1.3.2 one does not, and the run stops there: LXMF 1.3.2 sends at
most 287 bytes of content opportunistically, where 1.1.1 sends 295, so the
largest opportunistic message asked of the stock peer comes over a link.

An end-to-end case that fails outside the web client's code is reported as a
finding, with the gateway's refusals and drops of packets too long for the
node as its evidence (see `LXMF_QUESTIONS.md` L8). The runner also checks
that `rnsd` loaded `PostInterface.py` from its own config folder, a copy of
`RETICULUM_POST`'s file. `lxmf-tests/refresh-reticulum.sh` copies the Reticulum library in again.
