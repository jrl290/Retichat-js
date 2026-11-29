# Questions for the LXMF description

Where `LXMF_BEHAVIOUR.md` or its vectors left the LXMF code to guess. For
each open question the code does something for now, said below, and it is
easy to change.

L1 to L7 were asked of the description at `d47e1f6` and answered in it at
`4f07443` (branch `lxmf-description`, merged into `browser-lxmf` as
`d70099a`). Each says the answer, and what it changed here.

**L1. Counting the 493 levels (§2).** *Answered (5fdc32f):* the payload is
at depth 0, its elements at 1, a field's key and value at 2, and anything in
an array or map, keys included, one deeper; every value counts, a scalar as
much as a container; a value deeper than 493 refuses. Keys are one when stock
LXMF takes them as equal, spelled out case by case, and an array key is never
compared with another. New vector `payload_nesting`. *Changed:* the count. I
had counted containers only, from 1, so 492 arrays nested in a field with
the innermost empty were refused; they are now taken, as the vector says.
Array keys are no longer compared, and timestamps compare by the instant
they name, to the microsecond. The Reticulum library's own
msgpack guard of 256 levels now takes a caller's limit (browser-js
`238c590`), and payloads are read with 493.

**L2. A message on a delivery link for another address (§7.2).**
*Answered (a9a51a2):* dropped before anything else, not proved; a Resource
is proved by Reticulum on assembly first. *Changed:* nothing; that is what
the code did. A test now pins it.

**L3. Which delivery notifications count (§9).** *Answered (b13285d):* any
notification with the ticket counts, whatever its signature state and
whoever its source. *Changed:* nothing; a test now pins it.

**L4. Notifications and the seen hashes (§7.4, §9).** *Answered (47f9936):*
until it is recognised, a notification is handled as any message: filter,
proof, seen hashes; a repeated one is dropped. *Changed:* nothing; a test
now pins it.

**L5. When the 5 seconds start (§6.3).** *Answered (a78dea4):* when the send
starts, before any link is opened; while a direct Resource of the message is
moving, only time without progress counts. *Changed:* the wait now starts
again when the Resource starts and at each step of its transfer (see L12).
A message's `progress` events and its `resource` show the transfer.

**L6. A pushed message (§7.5).** *Answered (bd2349b):* yes, an LXMF data as
`/get` returns it, in a request to `/lxmf/delivery` on the RFed link,
answered `[true]`, `[false, "failed"]` or `[false, "invalid"]`; a push for the
Distro goes to RFed's Distro handling. *Changed:* `servePushes(link, {
distro })` answers those requests. A message that cannot be read is no
longer noted as held, so it waits at the node for the next `/get`.
`receivePropagated` gives what became of the message.

**L7. A name in element 0 as str (§4.1).** *Answered (4f07443):* stock LXMF
reads only a bin of UTF-8 there; the web client reads a bin or a str, cleans
it as LXMF-rust's `DISPLAY_NAMES.md` §3 says, counts "Anonymous Peer" as
none and takes off its own old ending. New fifth `delivery_announce_data`
example. *Changed:* the two readings are apart: `displayName` is the web
client's, `stockDisplayName` stock's. The client's `peer` event gives both.
See L9.

**L8. A finding of the end-to-end run: a stock sender's largest
opportunistic messages do not reach the web client through a gateway (§5.3).**
A stock LXMF 1.1.1 peer behind rnsd sends 295 bytes of content as one
packet with 391 bytes of plaintext. Toward the PHP node it carries a
transport id, so it is 515 bytes when rnsd's PostInterface uploads it, and
the PHP node, whose `max_packet_bytes` is 512, refuses the whole upload
(`400 packet too large`). Stock LXMF tried five times and failed the
message. The lost range is content of 288 to 295 bytes (384 to 391 of
plaintext, which encrypt to 400); with 287 bytes of content or less the
packet is at most 499 bytes in transit and arrives (the run sent 271 bytes,
and it did). Any other packet in the same upload is lost with it. The other
way works: the browser's 391-byte packets leave it as 499 bytes, and rnsd
takes them as 515 from the PHP node. This sits in the PHP node or the
gateway, not in the web client: should the node take 515 bytes from a
gateway, or the gateway's PostInterface leave out the transport id it does
not need? And should §5.3 say that the web client takes these packets only
when they reach it?

*Answered on Reticulum-post's `one-repo` (a14d925, 2e4e6db, d996aed;
merged into `browser-js` as 33db780):* the PHP node takes packets up to 516
bytes, the MTU plus the transport id a transport node inserts (`spec/POST.md`
§2); both PostInterfaces drop a longer packet on its own, so the rest of the
upload still goes (§10.2); the browser takes every packet up to 516 bytes,
and its interface refuses only packets over the node's `max_packet_bytes`
(R§5.3, §5.6). *Changed:* the browser interface's limit until registration,
512 to 516 (browser-js 0694bad, copied here as d5839e3), with tests. In the
runs that followed, stock's largest opportunistic message (391 bytes of
plaintext) reached the web client and was proved, under Node and in the
browser, with no refusal or drop in the gateway's log.

**L9. The web client's old name ending (§4.1).** *Narrowed on the switch
branch:* the cleaning of DISPLAY_NAMES.md §3 is already in the web client's
own `lib/display_name.js` (`clean`, `cleanAnnounce`), which the LXMF code
now uses. What is left: the exact form of the old ending. Are its brackets
round or square, its hex lower case, and must it name the announcing
address? *For now: it comes off only when it is a space, then the first 12
hex characters of the announcing address in either case, in round or square
brackets.*

**L10. A pushed message the application refuses (§7.4 step 2, §7.5).** A
push is answered `[true]` when the message is kept, held already or dropped
by the filter. What of one the application refuses before its proof, such
as a Group message with a bad Group id? *For now: `[true]`, and its
transient id is held, as for one the filter dropped.*

**L11. Keys that are str but not UTF-8 (§2).** Such a str reads as the empty
string. Are two of them in one map, or one of them and the empty str, one
key, so that the payload is refused? *For now: yes, one key.*

**L12. When a Resource starts (§6.3).** "The copy goes once the transfer has
shown no progress for that long." Does the transfer's start count as a step,
so that a Resource that starts 4.9 s into the wait has 5 s more? *For now:
yes; the wait starts again when the Resource is offered.*

**L13. Field keys written other than as small integers (§5.1, §9).** The
fields are "a map with integer keys". How is a key read that is written as a
float (`cb`, 5.0), or as a 64-bit integer (`cf`, 5)? *For now, as the old
web client and the phones read them: an integer of any width is the field
number; an entry under a float key is no field; any other key is as
decoded.*
