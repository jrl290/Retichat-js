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

**L9. How the web client cleans a name (§4.1).** *Answered (a12415a):*
§4.1 now gives the whole cleaning, then the placeholder ("anonymous peer" in
any case is none), then the old ending, in that order: only round brackets,
12 hex digits in either case that are the announcing address's own first 12,
something before them, only the last ending. The vector `name_cleaning` (27
names, each with stock's reading and the web client's) passes. Two things
the vector showed: stock's reading of an empty name is the empty string, not
none; and a leading U+FEFF is part of a name, while the browser's
TextDecoder drops it as a byte-order mark unless told not to (now
`ignoreBOM` in every decoder of `lib/lxmf`). The order changes one case of
the earlier test: "Anonymous Peer (<own hex>)" now reads "Anonymous Peer".

**L10. A pushed message the application refuses (§7.4 step 2, §7.5).**
*Answered (53a2019):* `[true]`, and held, for a message kept, held already,
dropped by the filter, refused whole (§2), or refused before its proof;
`[false, "failed"]` only for one the web client cannot take in. A message
refused whole was answered `[false, "failed"]` here until now; it is
`[true]` and held, with its own outcome, 'refused whole'.

**L11. Keys that are str but not UTF-8 (§2).** *Answered (53bf566):* yes,
one key: such a key reads as the empty str and is compared as it reads. The
vector `invalid_utf8_keys` (five payloads) passes as the code was.

**L12. When a Resource starts (§6.3).** *Answered (a75c1e5):* yes, the
Resource's start counts as progress, as the code did.

**L13. Field keys written other than as small integers (§5.1, §9).** The
fields are "a map with integer keys". How is a key read that is written as a
float (`cb`, 5.0), or as a 64-bit integer (`cf`, 5)? *For now, as the old
web client and the phones read them: an integer of any width is the field
number; an entry under a float key is no field; any other key is as
decoded.* *Answered (4383319, §9, Our rule: field numbers):* a field is
found only under a msgpack integer key, of any width, by its exact value; a
float key (even 12.0), a str, a bin, nil or a boolean is no field, and the
keys inside `d1` and inside a reaction (`40`) are read the same way. lib/lxmf
reads them so now, at every level; the vector `field_keys` passes.

**L17. Bytes that are not msgpack (§5.4, §7.5).** *Answered (4383319):* an
invalid byte, or a value that ends early, is not a message, so a push of it
is answered `[false, "failed"]`; a payload §2 refuses whole is answered
`[true]` and held. lib/lxmf did so since 73bc69d (`NotMsgpack`).

**L14. Which characters stock trims off a name's ends (§4.1).** *Answered
(19c89d9):* Python's white space, the 29 characters assumed here (Unicode's
White_Space and U+001C to U+001F), after every U+0000 is removed; nothing
else comes off. One change: app data that is not an array is stock's name
with nothing removed or trimmed, where it was cleaned like element 0 here.
The vector `stock_name_trimming` passes. This touches only stock's reading
(`stockDisplayName`), which the web client does not show.

**L15. A reaction that carries a ticket (§9).** *Answered (d1fab72):* a
message whose field `40` is a map is a reaction, never a notification,
whatever ticket it carries; a `40` that is no map is no reaction, and the
message is tested as if it had none. lib/lxmf's `isDeliveryNotification`
now says so, and the vector `delivery_notification_cases` (five messages
stock LXMF made with the web client's ticket) passes.

**L16. A title or content written as a str (§5.4).** *Answered (d1fab72):*
a str title or content is read as the text it holds, as the web client
before the switch and the phones read it; stock takes it and writes none.
A payload whose time is not a number, whose title or content is neither bin
nor str, or whose fields are not a map is still no message (our rule). The
vector `payload_element_types` (nine payloads) passes.
