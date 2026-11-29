# Questions for the LXMF description

Where `LXMF_BEHAVIOUR.md` (at `d47e1f6`, branch `lxmf-description`) or its
vectors left the LXMF code to guess. For each, the code does something for
now, said below, and it is easy to change.

**L1. Counting the 493 levels (§2).** How are nesting levels counted? *For
now: the payload's outermost array is level 1, each array or map inside a
container one level deeper, and a container at level 494 refuses the
payload. Scalars do not count as a level.* The vectors that pin this are in
`distro_group_sync_vectors.json`, which this work may not read; a sentence in
§2, or a vector in `lxmf_vectors.json`, would settle it.

**L2. A message on a delivery link for another address (§7.2).** A link
packet or Resource on a link to the web client's `lxmf.delivery` carries a
packed message whose destination hash is someone else's. Is it dropped?
*For now: dropped, unproved (a Resource is proved by Reticulum first).*

**L3. Which delivery notifications count (§9).** Must the notification's
source be validated, or its source the message's recipient, before it marks
a message delivered? *For now: any notification whose ticket is one the web
client waits on marks that message delivered; the ticket is 8 random bytes
only the recipient saw.*

**L4. Notifications and the seen hashes (§7.4, §9).** Do a notification's
hash go into the seen hashes, and is a repeated notification dropped as a
repeated message is? *For now: yes to both.*

**L5. When the 5 seconds start (§6.3).** "It goes when no proof has come
within 5 seconds": from when? *For now: from the moment the send starts,
before a link is opened for it.*

**L6. A pushed message (§7.5).** The RFed node may push a message over its
link (RFed's standard). Is what it pushes an LXMF data as `/get` returns it
(the destination hash, then the encrypted rest)? *For now:
`receivePropagated(data)` takes exactly that, notes its transient id as
held, and handles it as a fetched message.*

**L7. A name in element 0 as str (§4.1).** Element 0 is "bin of UTF-8, or
nil". When another client writes it as a str, is it read? *For now: read,
the same way.*
