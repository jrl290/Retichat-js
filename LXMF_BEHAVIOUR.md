# LXMF behaviour the web client needs

This describes, in our own words, what the web client needs of LXMF, the
messaging protocol that runs on Reticulum: what goes on the wire, what stock
LXMF 1.1.1 does with it, and the rules of our own on top. It is ours, under
this repository's MIT License. The web client's LXMF code is to be written
from it and its vectors. The LXMF code in `lib/rns/lxmf/` today is part of
the port in `lib/rns/`, written with AI assistance, and keeps that folder's
Reticulum License (`lib/rns/LICENSE`) until then.

The bar: someone who has never seen LXMF's source can write the web client's
LXMF code from these pages alone, and it works with stock LXMF 1.1.1 on stock
RNS 1.5.2.

LXMF runs on Reticulum. The Reticulum behaviour it builds on (identities,
encryption, packets, proofs, links, requests, Resources) is described in
Reticulum-post's `js/RETICULUM_BEHAVIOUR.md`, cited below as **R** with its
section numbers (R§3.2 and so on).

## 1. What this covers

**The web client is an LXMF client.** It sends and receives messages for its
own `lxmf.delivery` address. It keeps a propagation node, the RFed node, to
hold messages for it while it is away. It is never a propagation node itself.
All its tabs in one browser share one session (§11).

**What it uses:**
- the message format;
- sending opportunistically, directly over a link, and through a propagation
  node, and receiving each of those;
- the propagation node's `/get`, and propagation stamps;
- message stamps, for recipients who ask them, and tickets, which it
  remembers and stamps with;
- the announce data of delivery addresses and of propagation nodes;
- the fields it reads and writes.

**What it leaves out:**
- being a propagation node, or a node's peer (offers, syncing, peering
  keys);
- paper messages;
- asking stamps of others: it asks none (§4.1), and gives no tickets;
- compression: it announces none (§4.1);
- telemetry, commands, threads, icons and the other fields it does not use;
- group destinations.

**Two kinds of rule**, as in R. Most of what follows is what stock LXMF does,
and what other clients rely on. Rules of our own are marked **Our rule**, with
where they were decided. Where the web client does differently from stock
LXMF on its own side, the text says so. Several of these choices sit in the
web client's application (`app.js`), not its LXMF code. They are given here
where the LXMF code must offer what they need.

**How to read it.** As in R: byte strings are in hex, "A then B" means A's
bytes followed by B's, numbers are big-endian, lengths are in bytes, and times
are seconds since the Unix epoch.

**The vectors.** `vectors/lxmf_vectors.json` holds byte-exact examples, made
by stock LXMF 1.1.1 and RNS 1.5.2 with fixed keys and fixed randomness by
`vectors/make_lxmf_vectors.py`. Each vector names the sections it pins. The
script also checks every vector against the rules written here, using
SHA-256, X25519, Ed25519, HKDF, AES and msgpack directly, without LXMF or
RNS. Three identities appear: Alice (the sender), Bob (the recipient) and a
propagation node.

## 2. msgpack as LXMF writes it

A message's hash is taken over msgpack bytes (§5.2), and stock LXMF sometimes
makes those bytes again from what it decoded. So the web client writes msgpack
in the one form stock LXMF writes, each value in its shortest encoding:

- a non-negative integer as a positive fixint up to 127, then `cc`, `cd`,
  `ce`, `cf`; a negative one as a negative fixint down to −32, then `d0`,
  `d1`, `d2`, `d3`;
- times as float64 (`cb`), even when whole;
- byte strings as bin (`c4`, `c5`, `c6`), and text as str (`a0`–`bf`, `d9`,
  `da`, `db`);
- arrays and maps with the shortest length header (`90`–`9f`, `dc`, `dd`;
  `80`–`8f`, `de`, `df`);
- nil as `c0`, false as `c2`, true as `c3`.

R§2.5 says the same for Reticulum's own msgpack.

**Our rules on reading:**

- A str whose bytes are not valid UTF-8 is read as the empty string, and the
  rest as written (R§2.5). Stock LXMF refuses a payload holding such a str,
  key or value.
- A payload is refused whole in any of these cases, in any map or array at
  any depth:
  - a map repeats a key (keys compared as below);
  - a map has a map as a key, or an array that holds a map at any depth;
  - a value is nested deeper than 493 (depth counted as below).

  Stock LXMF cannot read such a payload and drops the message, so taking it
  would show the web client a message the other clients never see (James,
  2026-10-11; RFed SPEC §17.14). Pinned by `repeated_keys.test.mjs`.

  **When two keys are one.** Two keys of a map are one key when stock LXMF
  takes them as equal:
  - numbers and booleans of one value, whatever their encoding: 1 as a
    fixint or as `cc 01`, 1.0 as float32 or float64, and true are one key;
    so are 0, −0.0 and false. Values are compared exactly: 2^64 − 1 is not
    the float 2^64. NaN equals no key, not even NaN;
  - str of the same code points, compared as written and never normalised;
    bin of the same bytes. A str never equals a bin;
  - nil and nil;
  - ext of the same type and data, whatever its encoding. A timestamp (ext
    type −1) is compared by the instant it names, to the microsecond.

  An array key is never compared with another key, so a repeated array key
  that holds no map is no repeat.

  **Our rule: a str key that is not UTF-8** (2026-11-29). It reads as the
  empty str, as any such str does (above), and is compared as it reads. So
  two such keys in one map, or one of them and the empty str, are one key,
  and the payload is refused. One such key alone is no repeat. Stock LXMF
  refuses all of these payloads, since each holds a str that is not UTF-8.

  *Vector: `invalid_utf8_keys`* (five payloads, with whether the web client
  refuses each and stock LXMF's own verdict).

  **Depth.** The payload itself is at depth 0. Its elements, the fields map
  among them, are at depth 1, and a field's key and value at depth 2.
  Anything in an array or a map, keys included, is one deeper than the array
  or map that holds it. Every value counts, a scalar as much as an array or a
  map, and any value deeper than 493 refuses the payload. So a field can hold
  492 nested arrays or maps when the innermost is empty, or 491 when the
  innermost holds anything. 493 is where stock LXMF 1.1.1 (on CPython 3.13,
  with its recursion limit of 1000) stops reading a propagated message on its
  delivery path. LXMF-rust's `tests/delivery_nesting_probe.py` measured it
  end to end, and the web client and the phones use that one limit on every
  path.

  *Vector: `payload_nesting`* (nine messages at and past the limit, with
  their depth and whether each is refused).

## 3. Addresses

| Address | Destination name | Whose |
|---|---|---|
| a delivery address | `lxmf.delivery` | every LXMF user's: messages are sent to it |
| a propagation node | `lxmf.propagation` | a node that holds messages for others |

Each is a single destination of its identity (R§4.1). An LXMF address is
named by its destination hash. The web client's own `lxmf.delivery` has
ratchets (R§4.3), as stock LXMF gives every delivery address.

*Vectors: `identity_alice`, `identity_bob`, `identity_node`, `addresses`.*

## 4. Announces

### 4.1 Delivery addresses

A delivery address's announce (R§6) carries, as its app data, a msgpack array
of three:

| Element | Value |
|---|---|
| 0 | the display name, bin of UTF-8, or nil |
| 1 | the stamp cost the address asks of messages sent to it (§8.1): an integer from 1 to 254, or nil |
| 2 | what it supports: an array of integers, where `0` (`00`) means it can take compressed Resources |

Stock LXMF announces `[name or nil, cost or nil, [0]]`. A stock sender reads
the app data it remembers from the recipient's last announce (R§6.3), and
takes from it:

- the name from element 0, a bin of UTF-8. Every U+0000 in it is removed,
  wherever it is. Then white space is trimmed off both ends, as much as there
  is. White space here is what Python counts as white space: a character of
  Unicode's category Zs, or of bidirectional class WS, B or S. That is
  Unicode's White_Space characters (listed in step 2 below) and U+001C to
  U+001F as well, 29 in all. Nothing else comes off. Other controls, U+200B
  and U+FEFF stay, even at an end, and white space inside the name stays as
  it is. A str there, or bytes that are not UTF-8, gives no name. App data
  that is not an array is the name itself, from old clients, with nothing
  removed or trimmed;
- the stamp cost from element 1;
- whether to compress. Only one form says no: an array of three or more
  elements whose element 2 is an array without `0`. Everything else says
  yes:
  - no app data at all;
  - app data that is not an array (the old form);
  - an array of fewer than three elements;
  - an element 2 that is not an array;
  - an element 2 holding `0`.

When the answer is yes, the sender compresses a direct message's Resource
whenever bzip2 makes it smaller (R§10.2).

**Our rule: how the web client reads a name** (LXMF-rust `DISPLAY_NAMES.md`
§2.2, §3, §5.1 and §5.4, shared with the phones). It takes element 0 whether
it is a bin or a str, from its bytes as written. App data that is not an
array is the name itself, as for stock LXMF. Where the web client shows a
name sent as a str, stock LXMF shows none. It then cleans the name:

1. Bytes that are not valid UTF-8 give no name.
2. Each white-space character becomes a space (U+0020). These are Unicode's
   White_Space characters: U+0009 to U+000D, U+0020, U+0085, U+00A0,
   U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000.
3. These are removed:
   - the controls U+0000 to U+001F, U+007F and U+0080 to U+009F;
   - the direction marks and controls U+200E, U+200F, U+202A to U+202E and
     U+2066 to U+2069;
   - U+200B, U+2060 and U+FEFF.

   A tab, a line feed or U+0085 is already a space by now, and stays one.
   U+200C and U+200D stay.
4. Spaces at the start are dropped, and a run of spaces becomes one space.
   A removed character does not part two spaces.
5. The name is cut to its first 64 characters, counted as Unicode scalar
   values. Then spaces and U+200D at its end are dropped, as many as there
   are.
6. If nothing is left, there is no name.

Two more steps follow, in this order:

- **A placeholder.** A cleaned name that lower-cases to "anonymous peer"
  counts as none: some clients announce that placeholder.
- **The web client's old form.** Until 2026-09-23 the web client announced
  "<name> (<the first 12 hex characters of its address>)", and that ending
  is taken off. It comes off when all of these hold, the name first trimmed
  of white space at both ends:
  - the name ends in a space, "(", 12 hex digits in either case, then ")";
  - the digits are the first 12 of the announcing address's hash;
  - something comes before them.

  The name is then what comes before, trimmed. Only round brackets count,
  and only one ending comes off, the last. Another address's digits leave
  the name as it is.

**What the web client announces:** `[name or nil, nil, []]`, every time.

- **Our rule** (DESIGN_PRINCIPLES §9, privacy by default; LXMF-rust
  `DISPLAY_NAMES.md` §2.2). The name is the user's Announce Display Name, a
  setting labelled as public and empty by default. While it is empty, the
  announce carries nil. No other name goes here, and none is filled in for
  the user. Only the people the user writes to learn the Message Display Name
  (§9).
- No stamp cost: the web client asks no stamp of anyone.
- **Our rule: element 2 is always there, and is always an array without
  `0`.** The web client cannot read a compressed Resource (R§10.10), and that
  array is the only thing that stops a stock sender compressing for it.
  Suppose an announce of the web client's `lxmf.delivery` went out without
  app data, with fewer than three elements, or with anything but an array in
  element 2. Long messages from stock senders would then arrive compressed,
  and fail. The PHP node answers path requests for the browser (R§6.2), from
  the announces the browser sent, so every announce carries the array.
- A Distro Address announces `[name or nil, nil, [0xD0]]`. `0xD0` (`ccd0`) in
  element 2 is RFed's mark of a Distro Address (RFed SPEC §17.10), and the web
  client reads it in others' announces too. Stock LXMF reads that array only
  for compression. It holds no `0`, so a Distro Address gets no compressed
  Resources either.

**When the web client announces.** A transport node of RNS 1.6.2 passes on
only so many announces of one destination. It takes six in a row that each
come less than an hour after the one before. After that it refuses them until
an hour has passed since the last one it took, and then the count starts
again. An announce without a good network stamp (R§13.2) it drops before it
counts. Nodes of 1.6.2 also forget a path that nothing has used for 105
minutes.

**Our rule:** the web client keeps a record of its last announce and
announces only when one is due. One is due when any of these holds:

1. there is no record, or it is of another destination;
2. the interface id the PHP node gave the exchange is not the one the last
   announce went out on. A node that has no row of the browser gives it a new
   id, and knows no path to it. A page that is loaded again gets its old id
   back, and the node still has its path;
3. the app data is not what the last announce carried (a new name);
4. the last announce had no network stamp, and the destination has one now;
5. 65 minutes have passed since the last announce.

**Our rule, the limit:** announces with a network stamp are counted as a
1.6.2 node counts them, with 65 minutes in place of the hour, because those
nodes drop a count some minutes after the hour. Once six have gone out that
each came less than 65 minutes after the one before, the next one waits until
65 minutes after the last, whatever makes it due. An announce without a stamp
is not counted and does not wait.

The web client looks whether an announce is due when its exchange registers,
when its network stamp is made, and every 300 seconds while the exchange is
up (`announceIntervalMs` in its config). So a new name goes out within five
minutes, and an idle page announces once in 65 to 70 minutes.

The record is kept in the page's storage, so loading the page again does not
start the count again. It holds the destination hash, the interface id, the
app data, when the last announce went out and whether it had a stamp, and for
the limit the time of the last announce with a stamp and how many are in the
row. A time in the record that is later than the clock's (the clock was set
back) is taken as now, and written back as now, so that the 65 minutes run
from there.

An announce counts for the limit from the moment the interface has it, since
it may reach a node even when the page never hears that it did. Its interface
id goes into the record only when the interface reports that the PHP node has
taken it (R§5.7). Until then the record has none. So when the page closes in
between, or the interface reports the announce lost, the next look finds it
due, and the count stays as it is. A look while the announce is still on its
way does not take the missing id as a reason.

**A Distro Address's announces** go to the RFed node over its link, and reach
the network through the gateway (Reticulum-post `spec/POST.md` §15). The RFed
node keeps the last one handed in, whichever of the user's devices made it,
and sends that one on.

**Our rule:** they carry a network stamp too (R§13.2), made from the Distro's
own address and public key. Nodes of RNS 1.6.2 drop an announce without one,
and one handed in without it would take the place of another device's that has
it. The stamp is made once, worth 25, and kept for as long as the Distro is on
this device. An announce of the Distro is handed in only once its stamp is
made. Nothing else waits for that search: the other steps of a hello go on,
and when the stamp is made, the announce is handed in if it is still due. A
backup node that is brought in step before then gets no announce that time,
and gets it the next time.

What the client remembers it handed in (RFed.md §5.2) is the app data with the
extension in it. An earlier version of the web client handed in announces
without a stamp. What it remembered differs from what would go out now, so a
new announce is due at the next hello.

*Vectors: `delivery_announce_data`* (five app data, each with what stock LXMF
reads from it, and for the name written as a str what the web client reads),
*`name_cleaning`* (27 names, each with what stock LXMF reads and what the web
client reads), *`stock_name_trimming`* (what stock LXMF removes from a name
and what it trims off the ends, found by giving stock's own reader every
Unicode scalar value, and nine app data with stock's reading of each, the last
in the old form), *`sender_compression`* (seven forms of app data, and whether
a stock sender compresses for each, as stock LXMF decides it).

### 4.2 Propagation nodes

A propagation node's announce carries a msgpack array of seven:

| Element | Value |
|---|---|
| 0 | `false` (an old flag) |
| 1 | the node's time, in whole seconds |
| 2 | `true` while it is a propagation node |
| 3 | the most it takes in one transfer, in kilobytes |
| 4 | the most it takes in one sync from a peer, in kilobytes |
| 5 | an array of three: its stamp cost, its flexibility, its peering cost |
| 6 | a map of metadata (key `01`: its name, bin of UTF-8) |

Stock LXMF takes such data as valid only when all of these hold:
- it has at least seven elements;
- elements 1, 3 and 4 are numbers;
- element 2 is true or false;
- element 5 is an array whose first three elements are numbers;
- element 6 is a map.

The web client reads the stamp cost and the flexibility from its node's
announce (whole numbers, 0 or more) to stamp its uploads (§8.3).

*Vector: `propagation_announce_data`.*

## 5. The message

### 5.1 The payload

The payload is a msgpack array of four:

| Element | Value |
|---|---|
| 0 | when the message was made: float64 seconds |
| 1 | the title: bin of UTF-8, often empty |
| 2 | the content: bin of UTF-8 |
| 3 | the fields: a map with integer keys (§9), often empty |

A stamped message has a fifth element, the stamp (bin, §8).

The time is set when the message is first packed, and then kept. Packing the
same message again gives the same bytes and the same hash, whatever the clock
says. Pinned by `lxmf_dedupe.test.mjs`.

### 5.2 The hash and the signature

| Value | What it is |
|---|---|
| the hashed part | the destination hash (16 bytes), then the source hash (16), then the payload without its stamp, packed (for a received payload, see below) |
| the message hash | the full SHA-256 of the hashed part (32 bytes). It is the message's id: two copies of one message have one hash. |
| the signature | the Ed25519 signature, by the source's identity, of the hashed part then the message hash |

The destination and source hashes are those of the two `lxmf.delivery`
addresses.

**Without the stamp.** When a received payload has a fifth element, its
hashed part takes the payload as an array of four: the byte `94`, then the
first four elements' bytes exactly as received. Without a fifth element, the
payload is hashed exactly as received. Stock LXMF hashes a stamped payload's
first four elements as its own msgpack writes them. For a sender that writes
msgpack as §2 says, those are the same bytes.

*Vectors: every `message_*`; `message_stamped` and `message_ticket_stamped`
show that the stamp is left out.*

### 5.3 The packed message, and sizes

The **packed message** is the destination hash (16), then the source hash
(16), then the signature (64), then the packed payload, with its stamp if it
has one.

| What | Bytes |
|---|---|
| LXMF's overhead: the two addresses and the signature (96), the time (8), and an allowance of 8 for the rest of the payload's structure | 112 |
| a message's content size, as LXMF counts it: the payload less that time and that allowance | the packed payload's length less 16 |
| the most content that goes opportunistically (§6.1) | 287 |
| the most content that goes in one link packet (§6.2): the link MDU, 431 (R§5.3), less 112 | 319 |

**The largest opportunistic message.** An opportunistic packet carries the
packed message without its destination hash: the content size plus 96 bytes,
so at most 383, R§5.3's limit. Encrypted (R§3.2), 383 bytes pad to 384, and
the packet with its one address is 483 bytes, 499 once a transport node has
put its own address in. Stock LXMF has this limit since 1.3, and sends a
message with one byte more of content directly.

LXMF 1.1 sends up to 295 bytes of content so: 391 bytes, a packet of 499, and
515 on the way through a transport node. An RNode interface carries 508, and
a node of 1.6.2 drops a packet larger than its interface carries. So the web
client sends no message over 287 bytes this way, and still takes one that
comes (R§7.1).

*Vectors: `message_opportunistic_largest` (LXMF 1.1's: 295 bytes of content,
a packet of 499 bytes), `message_direct_packet` (300 bytes of content, a link
packet), `message_direct_resource` (320 bytes, a Resource).*

### 5.4 Reading a message

A packed message is read as the destination hash, the source hash, the
signature, then the payload. The web client takes the payloads stock LXMF
takes and refuses those it refuses (2026-11-29), with two exceptions: a map
(below), and a str that is not UTF-8 (§2).

- The payload is one msgpack value, an array of at least four elements. Bytes
  after that value are not read, but they are still part of the payload as
  received (§5.2). Bytes that are not msgpack, such as an invalid byte or a
  value that ends early, are not a message. A payload §2 refuses whole is
  refused whole, which is a different case: the two get different answers
  when pushed (§7.5).
- Element 3, the fields, is a map, or nil for no fields. Anything else there
  makes the payload no message.
- A fifth element is the stamp (§8.1). Any elements after it are not read.
- Elements 0 to 2 may hold anything, and stock keeps them as they came. Stock
  itself writes only a float64 time and a bin title and content: given a str,
  it writes the str's UTF-8 as a bin. Its own text getters read only a bin:
  `title_as_string` fails on anything else, and `content_as_string` gives
  nothing. Beyond that stock has no rule, so the web client reads these
  elements as LXMF-rust reads them, and a message reads the same on the web
  as on the phones:
  - the time: a float or an integer is that number. Anything else reads as
    0, and so does an integer above 2^63 − 1. The phones store and show such
    a message at that time, 1 January 1970;
  - the title and the content: a bin is read as UTF-8 (§5.1), and a str as
    the text it holds (one that is not UTF-8 reads as empty, as §2 says).
    Anything else reads as empty.

**Our rule: a map is no payload.** Stock also takes a map of four whose keys
are 0 to 3, since it reads the elements by those numbers. Stock never writes
one, and LXMF-rust refuses one, so the web client refuses it.

*Vector: `payload_element_types`* (fifteen payloads, with what stock LXMF did
with each and the web client's reading).

The signature is checked with the source address's identity, known from its
announce (R§6.3) or kept by the application. A message is then in one of
three states:

| State | When |
|---|---|
| validated | the signature checks out |
| invalid | the signature does not check out |
| source unknown | the source's identity is not known |

Stock LXMF hands on every message with its state, and so does the web
client's LXMF code. The application keeps the message whatever its state.
The state decides only whether a name the message carries is taken
(LXMF-rust `DISPLAY_NAMES.md` §5.2), and whether its ticket is remembered
(§8.2). Pinned by `lxmf_signature.test.mjs`.

## 6. Sending

### 6.1 Opportunistically

The message goes as one packet to the recipient's `lxmf.delivery` (R§7.1),
encrypted to its newest ratchet or its identity key. The packet's plaintext is
the packed message without the destination hash, which the packet's address
already gives, so it starts with the source hash. The content must be 287
bytes or less (§5.3).

The message is delivered when the recipient proves the packet (R§7.3,
R§7.4).

*Vectors: `message_opportunistic` (the message, and the packet as RNS sends
it), `message_opportunistic_largest`.*

### 6.2 Directly

Over a link to the recipient's `lxmf.delivery` (R§8):

- a packed message of 431 bytes or less (content of 319 or less) goes whole,
  destination hash included, as one link packet (R§8.4);
- a larger one goes as a Resource of the packed message (R§10).

Stock LXMF compresses that Resource when the recipient's announce says it can
take compression (§4.1). The web client never compresses.

The message is delivered when the recipient proves the link packet (R§8.5),
or the Resource (R§10.6).

### 6.3 Through a propagation node

A message for a recipient that may be away goes to a propagation node, which
holds it until the recipient fetches it (§7.5).

| Value | What it is |
|---|---|
| the LXMF data | the destination hash, then the packed message without the destination hash, encrypted to the recipient (R§3.2; to its newest ratchet when one is known) |
| the transient id | the full SHA-256 of the LXMF data: the message's id at the node |
| the entry | the LXMF data, then its propagation stamp (32 bytes, §8.3) |
| the upload | a msgpack array of two: the time (float64), then an array of entries |

The upload goes over a link to the node's `lxmf.propagation`. Stock LXMF
sends it as one link packet when it is 319 bytes or less, and otherwise as a
Resource. A stock node takes either.

**Our rule** (since 2026-09-22): the web client sends an upload as one link
packet whenever it fits the link MDU (431 bytes, R§5.3), not only up to 319,
and otherwise as a Resource. An upload over the MDU is never tried as a
packet. The web client
uploads one message at a time. Pinned by `propagation_upload_mdu.test.mjs`.

**The node's answer.** A stock node checks each entry's stamp (§8.3), and
keeps the entries whose stamps are good.

- *An upload sent as a packet.* When every stamp is good, the node proves the
  packet. Otherwise it sends a link packet holding the msgpack array `[0xf5]`
  (`91ccf5`), and closes the link.
- *An upload sent as a Resource.* The Resource is proved once it is complete
  (R§10.6), before the stamps are checked. A bad stamp then closes the link,
  with no answer. A stock node takes one message per Resource from a client;
  given more, it closes the link and keeps none.

The web client counts the message as sent to the node when that proof comes.
For a Resource upload, the proof says only that the transfer finished.

**Our rules for the propagated copy:**

- The propagated copy of a message is the message sent directly, byte for
  byte, with the same hash, so a recipient that gets both keeps one. Pinned
  by `lxmf_dedupe.test.mjs`.
- It goes at once when the direct attempt fails. Otherwise it goes when no
  proof has come within 5 seconds, or within 1 second for a contact known to
  be unreachable. The wait starts when the send starts, before any link is
  opened for it. While a direct Resource of the message is moving, only time
  without progress counts: the copy goes once the transfer has shown no
  progress for that long. The Resource's start, when it is advertised,
  counts as progress, and so does each report of its progress. So a
  Resource that starts 4.9 seconds into the wait puts the copy off until 5
  seconds after its start, or later if it moves on in the meantime.
- A message to a Distro Address goes only through the node, at once.

*Vector: `message_propagated`* (the message, the LXMF data, the transient id,
the stamp and the upload).

### 6.4 How the web client chooses

**Our rule** (the web client's plan, pinned by
`direct_delivery_representation.test.mjs`):

| Content | How it goes |
|---|---|
| 287 bytes or less | opportunistically |
| up to 319 bytes | directly, as a link packet |
| larger | directly, as a Resource |

The content size counts the message's stamp, if it has one (§8.4). A
propagated copy follows as §6.3 says. Stock LXMF sends directly unless the
application asks for opportunistic delivery, and when the content is over
287 bytes it sends directly even then.

**Our rule** (a route first). What is sent to a recipient that no node on the
way has a route to is dropped, and nothing says so. The browser's node has no
route when the recipient's key came from a link, a QR code or a group's
invite, and nodes forget routes: a node of 1.6.2, and the browser's own node,
drop one that nothing used 105 minutes after the announce that made it. So the
client looks first when an announce of the recipient last arrived here
(R§6.3). When that was less than 60 minutes ago, or a link to the recipient is
up, the direct attempt goes as above. Otherwise the client asks for the path
(R§6.4), and the direct attempt goes when the recipient's announce arrives.

- The waits of §6.3 run from when the send starts, as ever. So for a recipient
  nobody answers for, the propagated copy goes after the same 5 seconds, or 1.
- An announce that comes within 15 seconds of the request still starts the
  direct attempt of a message that is not delivered yet, its propagated copy
  gone or not. A recipient across a LoRa hop can take that long to answer, and
  one that gets both copies keeps one.
- When none has come by then, the direct attempt has failed: no route to the
  recipient is known. With no propagation node set, that fails the message.
- Messages that wait for the same recipient share one request. A later one
  asks again, once the 15 seconds are over.
- A message to a Distro Address goes only through the node, and asks nothing.
- The announce that brings the route may ask for a stamp the message does not
  have (§8.4). The direct attempt goes once that stamp is made. Above the
  highest cost set, the message fails, and no propagated copy goes.

## 7. Receiving

### 7.1 An opportunistic message

The web client's `lxmf.delivery` hands on the decrypted plaintext of a packet
(R§7.2). The LXMF data is the address's own hash, then that plaintext.

### 7.2 A message over a link

Someone may open a link to the web client's `lxmf.delivery` (R§8.1). On it:

- an ordinary link packet (R§8.4) carries a packed message, whole;
- a Resource carries a packed message. It is taken when its data length
  (`d`, R§10.3) is at most 1,000,000 bytes, LXMF's delivery limit of 1,000
  kilobytes. A larger one is refused at its advertisement (R§10.7).

Pinned by `lxmf_delivery_limit.test.mjs`.

**Our rule** (2026-11-29, from James's ruling of 2026-09-30 that a message
the web client drops gets no proof): a packed message on this link whose
destination hash is not the web client's own `lxmf.delivery` is dropped
before anything else is done with it, and is not proved. A Resource has
already been proved on assembly (R§10.6) by then. Stock LXMF proves the link
packet first, then drops a message for an address it does not hold.

### 7.3 A message fetched from a propagation node

An LXMF data from `/get` (§7.5) must start with the web client's own delivery
hash (16 bytes). The rest is decrypted with the web client's identity and
ratchets (R§3.3), and the message is that hash, then the plaintext.

### 7.4 What happens to a received message

**Our rule: the privacy filter first** (James, 2026-09-30: a dropped message
gets "no proof, no ticket reply, no name, no store"). As soon as a message is
decrypted, and before it is read, the application's filter decides on its
source (the 16 bytes after the destination hash). It keeps a source it knows,
such as a contact the user added or a member of a Group the user is in. For
any other source, it may look into the fields just far enough to see whether
this is a message for a Group the user holds. A message it does not keep is
dropped on the spot: not read, not proved, no ticket remembered, nothing
stored. (Stock LXMF proves a delivery packet before it reads it, and drops an
ignored source only after reading.) Pinned by `privacy_filter.test.mjs`.

**Then:**

1. The message is read (§5.4). One that is not a message, or is refused whole
   (§2), is dropped. Its packet is still proved when the filter kept it for
   its source, but not when it got in only as a Group message.
2. The application may still refuse the message, before the proof. A message
   whose Group id is not a str of 32 hex characters is always refused (RFed
   SPEC §17.14). The filter is asked again about Group messages, Group
   invites and Distro identity transfers. A refused message is dropped,
   unproved.
3. The packet is proved: R§7.3 for an opportunistic packet, R§8.5 for a link
   packet.
4. The ticket the message carries, if any, is remembered (§8.2).
5. The application drops a message whose hash it has seen before, so a
   message that came both directly and through the node is kept once.
   **Our rule:** the hashes seen are kept across reloads, the newest 2,000.
   Pinned by `lxmf_dedupe.test.mjs`.

**A Resource** is proved when it is complete (R§10.6), before the filter can
see the message in it: the source is inside the encrypted data, and a
delivery link is not identified. So a stranger's message that comes as a
Resource is proved, then dropped unread.

The web client sends nothing back for a message beyond its proof: LXMF has no
reply to a ticket. Pinned by `lxmf_tickets.test.mjs`.

### 7.5 Fetching from a propagation node: `/get`

The web client keeps a link to its propagation node's `lxmf.propagation`, and
identifies on it with its delivery identity (R§8.6). The node then answers
requests to the path `/get` (R§9) about the messages it holds for that
identity's `lxmf.delivery`:

| Request data | The node answers |
|---|---|
| `[nil, nil]` | the list of transient ids it holds for the address, smallest message first |
| `[wants, haves]` or `[wants, haves, limit]` | First it deletes every message in `haves`. Then it answers the list of the LXMF data of every message in `wants`, each without its propagation stamp. With a limit, it stops at about `limit` kilobytes. |
| `[nil, haves]` | it deletes them, and answers an empty list |

`wants` and `haves` are arrays of transient ids (bin, 32 bytes each), or nil.
A node that will not answer sends a number instead: `0xf0` when the link has
not identified, and `0xf1` when the identity has no access. Request data the
node cannot make sense of gets nil. The transient id of an LXMF data the node
returns is its full SHA-256 (§6.3).

A stock client asks for the list. It then asks for every message it does not
have, with the ones it has as `haves` and its own limit of 1,000 kilobytes.
Last, it deletes what it got.

**Our rules** (the web client's fetch, pinned by `propagated_push.test.mjs`
and `propagated_purge.test.mjs`):

- It asks for one message at a time, `[[id], nil]`.
- A listed message it already holds is not downloaded again; it goes
  straight into the purge. It may hold a message because the RFed node pushed
  it over its link (RFed's standard), or because an earlier fetch got it and
  the purge never arrived. The check is made before each download, and again
  when the download's answer is in, since a push can land in between. A copy
  that came back anyway is purged unread.
- It purges every message the node returned, whatever it made of the message:
  kept, dropped by the filter, or unreadable. It sends all of these, together
  with the listed ones it already held, in one `[nil, ids]` at the end.

**A pushed message** (RFed's standard, `RFed.md` §3.3 and §3.4). The RFed
node also sends the web client each new message it holds for the web
client's address, over its RFed link: a request to the path
`/lxmf/delivery` whose data is one LXMF data (bin), exactly as `/get` would
return it, the destination hash then the encrypted rest, without the stamp.
Its transient id is its SHA-256, as for `/get`. The web client takes it as a
fetched message (§7.3), and answers:
- `[true]` when it holds the message: kept, held already, dropped by the
  filter, refused whole (§2), or refused before its proof (§7.4, step 2).
  The message's transient id is then noted as held, so the next `/get`
  purges it without downloading it (above);
- `[false, "failed"]` when it cannot take the message in: shorter than 48
  bytes, for neither its own address nor its Distro's, impossible to
  decrypt, or decrypted to something that is not a message (§5.4), bytes
  that are not msgpack among them. The message then
  waits at the node, and the next `/get` downloads it and purges it unread;
- `[false, "invalid"]` when the data is not a bin of more than 16 bytes.

A push for the web client's Distro goes to its Distro handling, which is
RFed's.

*Vector: `propagation_get`* (each request's data, the web client's request
for one message among them, the answers, and the refusals).

## 8. Stamps and tickets

### 8.1 Message stamps

A delivery address can ask a stamp cost of the messages sent to it (§4.1).
The stamp is proof of work, so that sending costs a little.

| Value | What it is |
|---|---|
| the workblock | for each round n, from 0 up to the number of rounds less one: 256 bytes of HKDF-SHA256 (R§2.3), with the material as input key, empty info, and as salt the SHA-256 of these bytes: the material, then n in msgpack (§2: one byte up to 127, then `cc` and one byte, then `cd` and two). The rounds' bytes are joined in order. |
| a message stamp | 32 bytes whose SHA-256, taken over the workblock of the message hash (3,000 rounds) then the stamp, is at most 2^(256 − cost) when read as a 256-bit big-endian number |
| its value | how many leading zero bits that SHA-256 has |

A stamp is found by trying random 32 bytes until one is good. It goes in the
payload as its fifth element (§5.1), and is in neither the hash nor the
signature (§5.2). "At least `cost` leading zero bits" is the same rule, except
for the one number 2^(256 − cost) itself.

The web client asks for none (§4.1), and makes them as §8.4 says. A
recipient that asks a cost and enforces it drops a message without a good
stamp. A stock recipient does so after it has proved the packet, and stock
LXMF enforces stamps only when it is set to.

*Vector: `message_stamped`* (cost 8; the workblock's SHA-256 is given).

### 8.2 Tickets

A ticket lets a sender skip the work. A recipient can give its correspondent
a ticket in a message's field `0c`: a msgpack array of two, the time it
expires (whole seconds), then the ticket (16 random bytes). The correspondent
can then stamp its messages to that recipient with the first 16 bytes of the
SHA-256 of the ticket then the message hash, in place of a proof of work.
Stock LXMF gives tickets that last 21 days.

The web client **remembers** the ticket of a validated message (§5.4) that the
filter keeps, when the ticket has that form and has not expired. It keeps one
per source, the newest in place of the one before, across reloads until it
expires. It stamps its messages to that source with the ticket (§8.4).
Pinned by `lxmf_tickets.test.mjs`.

The web client also puts something else in field `0c`: see §9.

*Vectors: `message_with_ticket`, `message_ticket_stamped`.*

### 8.3 Propagation stamps

A propagation node can ask a stamp of every message uploaded to it (§4.2),
and stock nodes do.

- The material is the message's transient id (§6.3). The workblock has 1,000
  rounds, and the rule of §8.1 decides.
- The stamp goes after the LXMF data in the upload's entry (§6.3). The node
  takes it off before it hands the message on (§7.5).
- A stock node takes a stamp worth at least its cost less its flexibility.

- A node hands a message on to another node only when its stamp is worth what
  the other one takes. Nodes on the defaults of LXMF 1.3.2 announce a cost of
  22.5 and a flexibility of 3, so they take 19.5. Nodes on the defaults before
  that take 13.

**Our rule** (RFed's standard, `RFed.md` §8): the web client stamps at the
node's announced cost less its flexibility, the least the node takes, a
fraction rounded up, and never below 20. A flexibility it does not know counts
as none. An RFed node takes 8, but a message stamped at 8 stays at the RFed
nodes: a recipient who fetches at any other node would never get it, though
the message shows as sent. A Distro Sync message goes to RFed nodes only and is
stamped at what the node takes (`RFed.md` §5.5). Stock LXMF clients stamp at
the full announced cost. Pinned by `lxmf-tests/client.test.js`.

**Our rule** (James, 2026-11-30): while the node's stamp is made, the
message shows the stamping mark, with Cancel and the time, as §8.5 says. The
setting of §8.4 does not cover the node's stamp: it is made whatever its
cost, and nobody is asked.

*Vector: `message_propagated`* (cost 8, its stamp and the stamp's value).

### 8.4 Making a stamp for a recipient

**Our rule** (James, 2026-11-29): the web client finds the cost and makes a
stamp as stock LXMF 1.1.1 does, but a setting gives the highest cost it makes
a stamp for without asking, and above it the user is asked first. Stock LXMF
has nothing like the setting: it works on a stamp until it finds one,
whatever the cost, and only cancelling the message stops the work.

- **The cost.** The cost is element 1 of the recipient's latest delivery
  announce (§4.1), path answers included. Each announce replaces what the
  one before said, a nil included. The cost is kept across reloads, and
  forgotten 45 days after the announce that told it. A cost of 1 to 254 asks
  for a stamp. Nil, or no announce known, asks none. (Stock LXMF announces
  only 1 to 254, and the web client takes anything else, from another
  client, as no cost.) A message takes the cost known when it is sent. One
  that waits for a route (§6.4) with no stamp on it takes the cost of the
  announce that brings the route, because a recipient never heard before says
  what it asks only there. A recipient proves a message before it looks at
  its stamp, so a message without the stamp would show as delivered and be
  dropped. No other later announce changes it.
- **A ticket first.** The web client may hold an unexpired ticket from the
  recipient (§8.2). Then it stamps the message with the ticket: the first 16
  bytes of the SHA-256 of the ticket then the message hash. That takes no
  work, and is used whatever the cost, also when the recipient asks none. So
  a ticket stamp is never above the setting.
- **Otherwise, the work.** With a cost asked and no ticket, the web client
  finds a stamp worth at least the cost (§8.1), over the workblock of the
  message hash, 3,000 rounds. Each try is good with a chance of just over
  2^−cost, so a stamp takes about 2^cost tries on average: each point of cost
  doubles the work.
- **Its place.** The stamp is the payload's fifth element (§5.1), and is in
  neither the hash nor the signature (§5.2), so the message hash is known
  before the work starts. The packed message includes it, and so does the
  content size (§5.3): a 32-byte stamp adds 34 bytes, a ticket stamp 18. So
  the method (§6.4) is chosen with the stamp counted. A message that would
  have gone opportunistically may go directly once stamped. The propagated
  copy (§6.3) carries the same stamp.
- **Waiting for it.** The message is not sent until its stamp is ready. Its
  send, with the waits of §6.3, starts then. Stamps that take work are made
  one at a time, in the order the messages were sent; a ticket stamp is made
  at once. So a long stamp holds up every later message whose stamp takes
  work, and each shows the stamping mark while it waits (§8.5).
- **The setting.** A setting gives the highest cost the web client makes a
  stamp for without asking. It starts at 20. The setting shows the average
  time a stamp of that cost takes on this device: about 2^cost tries, at the
  rate this device makes them, measured where the stamps are made. From cost
  20 the tries run on as many workers as the browser reports cores, and the
  rate is theirs together, where the session can start workers: a tab that
  runs the session itself can, but the session's shared worker (§11.1)
  cannot in Chrome or Safari, so there every stamp is made on the shared
  worker's own thread. The setting is for message stamps only: the stamps
  the RFed node asks (§8.3, §8.5) are made whatever the setting, and nobody
  is asked.
- **Above the setting.** The user is asked before such a stamp is made: the
  web client says that the recipient asks a stamp above the setting, and how
  long one takes on this device on average. If they agree, that message's
  stamp is made as above. If not, nothing is sent.
- **Nobody to ask.** A send with nobody there to ask, such as a Group
  envelope, gets no stamp above the setting: the message is not sent, and
  says why. A yes stays with its message until the message is sent, also
  when its stamp starts again in a new session (§11.1).
- **No tickets given.** The web client asks no stamp of anyone, and field
  `0c` of its messages carries its delivery-notification ticket (§9), so it
  gives no LXMF tickets.

The question and the setting are the application's. The LXMF code offers
what they need: the cost, and whether a ticket stamps the message, before
any work starts, and the rate at which this device makes tries.

*Vectors: `message_stamped` (a stamp of cost 8), `message_ticket_stamped` (a
ticket stamp, with no cost asked), `message_stamped_goes_direct` (270 bytes
of content, which the stamp takes past the opportunistic limit).*

### 8.5 While a stamp is made

**Our rule** (James, 2026-11-30): a message that waits for a stamp shows that
it does, and a long stamp can be cancelled. This holds for every stamp the
web client makes that takes work:

- a recipient's (§8.4);
- the propagation node's (§8.3), for a message that goes through the node, a
  message to a Distro Address among them;
- a channel post's, which the RFed node asks (`RFed.md` §4.2).

A ticket stamp, and a stamp at cost 0, take no work, so nothing waits for
them.

- **The mark.** From when a message or a post starts to wait for its stamp
  until the stamp is made, waiting its turn included, it shows a distinct
  stamping mark in place of its other marks. Its usual marks follow. There
  is no bar.
- **Cancel, and the time.** With the mark come a Cancel button and the time:
  the average time a stamp of its cost takes on this device, as the setting
  measures it (§8.4), and, once its work has started, how long it has run.
  They show from the start when that average is over 5 seconds, and
  otherwise once the work has run 5 seconds. There is no countdown. Each try
  is as likely to be good as the one before, so however long a stamp has
  run, the work still to come is on average the whole average again: more
  than a third of stamps (e^−1, 37%) take longer than the average, and one
  in a hundred more than 4.6 times it.
- **When it is cancelled.** Cancel stops the work, and nothing that waited
  for the stamp is sent. The message or post stays where it is, marked not
  sent, and says that its stamp was cancelled, as a message with nobody to
  ask does (§8.4). For a Group post, Cancel stops every stamp still to be
  made for it, and the members they were for are not sent it.
- **Deleting.** Deleting a conversation stops the work on its messages'
  stamps, and they are not sent.
- **Distro Sync.** Distro Sync's stamp, a propagation stamp over the marked
  message (`RFed.md` §5.5), is made as the node's other stamps are, whatever
  the setting, and nobody is asked. But no message on screen waits for it:
  it carries, for the Distro's other devices, the copy of a message already
  sent or a membership message, and the message itself goes its own way. So
  nothing shows its mark, and it has no Cancel.

The mark, Cancel and the time are the application's. The LXMF code offers
what they need: for each stamp that takes work, when it starts to be waited
for, when its work starts, and when it is made; and a way to stop the work.

## 9. Fields

The fields the web client reads and writes:

| Field | Value | Whose |
|---|---|---|
| `05` file attachments | an array of `[name (str), data (bin)]` | LXMF's |
| `06` image | `[type (str, such as "webp"), data (bin)]` | LXMF's |
| `07` audio | `[mode (int), data (bin)]` | LXMF's; read, never sent |
| `0c` ticket | LXMF's `[expires, ticket]` (§8.2), or the web client's own delivery-notification ticket (below) | both |
| `40` reaction | a map: `00` the hash of the message reacted to (bin, 32 bytes), `01` the reaction (bin of UTF-8) | LXMF's |
| `d1` Retichat's field | a map with small integer keys. Key `0` is the Message Display Name (bin of UTF-8); the other keys are Retichat's own (Groups, reactions). A `d1` that is not a map is ignored, and so are keys not known. | ours: LXMF-rust `DISPLAY_NAMES.md` §2.1 and §10 |
| `fb`, `fc`, `fd` | a custom type (str), its data, its metadata | LXMF's slots; the web client uses them for RFed's Distro messages (types `rfed.distro.…`, RFed SPEC §17.9 and §17.11) |

**Our rule: field numbers** (RFed SPEC §17.14). A field is found only under a
msgpack integer key, of any width: `cc 0c`, and a uint 64 or an int 64
holding 12, are field `0c` as `0c` is, and an integer key is compared by its
exact value. An entry under a float key is no field, even an integral one
such as the float 64 12.0, and no other key (a str, a bin, nil, a boolean) is
a field number either. The keys inside `d1` and inside a reaction (`40`) are
read the same way. Stock LXMF differs: it finds a field by Python's equality,
as it compares keys (§2). So to stock a float key of an integral value is that
field: a ticket under 12.0 is remembered, and an image under 6.0 is field
`06`. True is field `01` to stock. Stock never writes such a key, and the
phones read fields as above, so the web client does too.

*Vector: `field_keys`* (ten messages, each with one field under a key written
another way, with what stock LXMF found under it and the fields the web
client reads).

**Our rule: the delivery-notification ticket.** Every message the web client
sends to a contact carries its own ticket in field `0c`: 8 random bytes,
written as 16 lower-case hex characters, a str (`b0`, then the 16
characters). The message's propagated copy
carries the same one. A recipient that understands it answers with a delivery
notification, a message with these three marks:
- no content;
- no attachment (no field `05`, `06` or `07`);
- field `0c` carrying the ticket back, as that str or as the 8 bytes in bin.

A received message with all three marks is a notification, and is never shown
or stored as a message. When its ticket is one the web client is waiting on,
the message that carried it is marked delivered; that is how a propagated
message gets marked. Any notification with such a ticket counts, whatever
its signature state and whoever its source. The ticket travelled inside the
message, encrypted to the recipient, so only the recipient could send it
back. Until it is recognised, a notification is handled as any message is
(§7.4): the privacy filter, the proof, and the seen hashes. So its hash is
recorded, and a repeated notification is dropped as a repeated message is.
A message that carries an attachment is always a message, never a
notification.

A message whose field `40` is a map is a reaction, and never a notification
either, whatever ticket it carries (2026-11-29). A reaction has no content and
no attachment, and the ticket it carries is its sender's own, never one the
web client is waiting on, so taken for a notification it would be lost. On
every path the reaction is looked for before anything that would store, show
or count a message (REACTIONS-DESIGN.md §3), so before the notification test,
as the web client's earlier code did. A `40` that is not a map is no reaction,
and the message is tested as if it had none.

LXMF's own `[expires, ticket]` is never looked up as one of these tickets. The
web client sends no notifications itself.

*Vectors: `message_with_fields` (attachments, an image, `d1`, and the
delivery-notification ticket), `message_reaction`,
`delivery_notification_cases` (five messages that carry the ticket, and what
the web client takes each for).*

## 10. What is stored, and for how long

| What | For how long |
|---|---|
| the hashes of the messages seen (§7.4) | the newest 2,000, across reloads |
| the transient ids of the propagated messages taken (§7.5) | the newest 2,000, across reloads |
| the tickets remembered (§8.2) | one per source, across reloads, until each expires |
| the propagation node's stamp cost and flexibility (§4.2) | across reloads, replaced by each announce of the node |
| the stamp cost each recipient asks (§8.4) | across reloads, 45 days after the announce that told it |
| the highest cost stamped without asking (§8.4) | across reloads, until the user changes it |
| a message still being sent, with the user's yes to a stamp above the setting (§8.4) | until its send ends, across reloads (§11.1) |
| the record of the last announce (§4.1) | across reloads, with the identity |
| the network stamp of the Distro Address (§4.1) | across reloads, as long as the Distro is on this device |
| the identity, its ratchets, and others' ratchets | as R§11 says; a key that fails to load is never erased or replaced (§11.2) |

## 11. The session in the browser

### 11.1 One session per browser

**Our rule** (James, 2026-11-30): the tabs of one browser share one session.

- **One worker.** One shared worker for the site runs the session: the
  Reticulum stack (R), the session with the PHP node (Reticulum-post
  `spec/POST.md`), LXMF, the sends and the stamps. Each open tab is a window
  onto that session, so a new tab takes nothing from another, and nobody is
  asked to move the session. Another browser or device with the same
  identity still takes it over, as `spec/POST.md` §9 says.
- **A tab that closes.** A send or a stamp goes on when its tab closes, as
  long as another tab of the site is open. When the last tab closes, the
  browser stops the worker. Where the browser offers more time, the web
  client asks for it: Chrome on the desktop keeps a shared worker made with
  its `extendedLifetime` option for up to 30 seconds after the last tab
  closes, so a reload of the only tab keeps the worker.
- **The next open.** Once the worker has stopped, the next tab to open
  starts the session again from storage. A send that had not gone out yet
  carries on: one waiting for its stamp, for its turn, or for the session to
  be ready. A stamp that was being made starts its work again. Nothing is
  lost by starting it again, because each try is a fresh draw (§8.5). No
  message fails because its tab closed or its page was reloaded.
- **Unconfirmed** (James, 2026-11-30). A send that had gone out with no
  answer yet when the worker stopped (a packet without its proof, an upload
  without the node's answer) is not sent again at the next open, and no
  longer shows as being sent:
  - *A direct message* is marked unconfirmed, and says that the session
    stopped before its delivery was confirmed. The web client still waits
    on its delivery-notification ticket, so a notification that comes later
    marks it delivered (§9).
  - *A Group post*: the members whose envelopes had gone out with no answer
    count as unconfirmed, and the post says so.
  - *A channel post* is decided by the node's echo of it, as every post is:
    the node fans each post it stores out to the channel's subscribers, the
    poster's own device among them when it is subscribed (`RFed.md` §4.3),
    so when the echo comes, in a push or a pull, the post shows as sent.
    Until then it is marked unconfirmed.

  Nothing sends an unconfirmed message again by itself; the user can, with
  their own action. A direct message goes again as the same message, with
  the same hash, so a recipient that has it already keeps one (§6.3). A
  Group post goes again to the members it was not confirmed for. A channel
  post goes again as the same post, and a node that has it already answers
  `[true]` without storing it or fanning it out again (`RFed.md` §4.2). No
  timer decides any of this.
- **In the background.** Chrome on Android, which has shared workers since
  version 148, may stop the worker when the browser goes to the background.
  The session then starts again from storage when a tab comes back.
- **No shared workers.** A browser without shared workers runs the session
  in its one tab. A second tab then says that the web client is open in
  another tab, and offers to use it there instead, which stops the first.
  The tab that takes over carries on the unfinished sends from storage.
- **Versions.** A tab talks only to a worker of its own version. When a tab
  of a newer version opens, the older worker stops, and its tabs are told to
  reload. Its unfinished sends carry on in the new worker, from storage. A
  tab older than the worker that runs is told to reload too.

What is kept across a stop is §10's. A shared worker cannot use the page's
`localStorage`, only IndexedDB, so whatever the session reads and writes is
kept where the worker reaches it.

### 11.2 Starting, and keys that will not load

**Our rule** (James, 2026-11-30):

- **The curves first.** At startup, before anything reads or writes
  storage, the web client checks whether the browser's WebCrypto has
  Ed25519 and X25519 (R§2.2). Where it lacks either, the web client uses a
  small JavaScript implementation of the missing curve: audited, under the
  MIT License, pinned to an exact version, served from the web client's own
  site and never from a CDN, and loaded only when it is needed. Its notice
  goes in the third-party notices. (James, 2026-11-30: "Add small library".
  `@noble/curves` is the one suggested; its size is to be confirmed.) If it
  cannot be loaded, the web client says so, and reads and writes nothing.
- **Too old to run.** A browser that cannot run the web client at all, one
  without JavaScript modules or import maps for instance, gets a plain page
  in the app's place. It says that the browser is too old, that the
  identity and the messages stay on this device, and to open the page in an
  up-to-date browser. Nothing is written.
- **Moving the identity.** That page has a "Show my private key" button,
  the same as the app's own export, with the same warning, so that the
  identity can be moved to another device. It reads the key only when
  pressed, and writes nothing.
- **A key that will not load.** A stored key that fails to load is never
  erased or replaced: the identity's own, a Distro's, or the ratchets (R§4.3
  says the same of the ratchets). When an identity's key fails, the web
  client says that the identity could not be opened, and why, and offers
  nothing that would write over it: no new identity, and no import.

## 12. The vectors

`vectors/lxmf_vectors.json` is made by `vectors/make_lxmf_vectors.py` from
stock LXMF 1.1.1 and RNS 1.5.2. All byte strings are hex, and each vector's
`pins` names the sections it pins.

| Vector | Pins |
|---|---|
| `payload_nesting`, `invalid_utf8_keys` | §2 |
| `identity_alice`, `identity_bob`, `identity_node`, `addresses` | §3 |
| `delivery_announce_data`, `name_cleaning`, `stock_name_trimming`, `sender_compression` | §4.1 |
| `propagation_announce_data` | §4.2 |
| `message_opportunistic` | §5, §6.1 |
| `message_opportunistic_largest` | §5.3, §6.1 |
| `message_direct_packet`, `message_direct_resource` | §5.3, §6.2 |
| `payload_element_types` | §5.4 |
| `message_with_fields` | §5.1, §9 |
| `message_reaction`, `delivery_notification_cases`, `field_keys` | §9 |
| `message_with_ticket` | §8.2 |
| `message_stamped` | §5.2, §8.1, §8.4 |
| `message_ticket_stamped` | §8.2, §8.4 |
| `message_stamped_goes_direct` | §8.4 |
| `message_propagated` | §6.3, §7.3, §8.3 |
| `propagation_get` | §7.5 |

The vectors include private keys, so that every value can be worked out
again. They are test keys, made for this file and nothing else.

To make the file again, or to check that stock LXMF still makes the same
bytes and that the rules above still hold, run from the repository root:

```
.venv/bin/python -I vectors/make_lxmf_vectors.py
.venv/bin/python -I vectors/make_lxmf_vectors.py --check
```

Here `.venv` is a Python environment with stock RNS 1.5.2, LXMF 1.1.1,
`cryptography` and `msgpack` installed.
