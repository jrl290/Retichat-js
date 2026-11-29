/**
 * Retichat's own message-field helpers: attachments, reactions, the custom
 * triple that carries a Distro's control messages, and a message's Group
 * entries, with the reader that takes them from a received message's bytes.
 * Each takes plain values (a fields Map, a packed payload's bytes, a list of
 * names, a message's two field maps) and uses nothing of the LXMF
 * translation in lib/rns/lxmf/. What is read from a payload's bytes is
 * decoded with the web client's msgpack reader (lib/rns/msgpack.js), as the
 * rest of a received payload is.
 *
 * They were written for Retichat after the translation's first commit
 * (739190b, 2026-07-02), and sat in lib/rns/lxmf/lxmf.js and lxmf_message.js
 * until 2026-11-29. Those two files import them from here and export them as
 * before, so nothing that uses them changes. Where each came from:
 *   - extractGroupFields: 5a392b5 (2026-07-26);
 *   - distroSentCopyFromFields: 45b5bc5, distroTransferKeyFromFields:
 *     1777b8c (2026-09-24);
 *   - attachmentsFromFields, mimeForName, isImageAttachment, extensionOf,
 *     carriesAttachment: 2cd4513 (2026-09-30); outgoingImage and
 *     setAttachmentFields: 2d064a6 (2026-10-17);
 *   - pickEntries and numericKey: 1553d80 (2026-09-30);
 *   - distroChannelSyncFromPayload: 69ff01e (2026-10-02);
 *     distroGroupSyncFromPayload: 612c231 (2026-10-10); groupEntriesOfPayload:
 *     ea54aeb (2026-10-11);
 *   - customText and routingFields: 861cd27 (2026-10-11);
 *   - groupInfo and groupFieldsOfPayload, with fieldsOffset and decodeValue:
 *     61785e2 (2026-10-11);
 *   - readReaction (reactionOfPayload), reactionField and sentHashFromFields:
 *     b1d5178; setSentHash: 9016f36 (2026-10-17);
 *   - distroControlType: 1ac43ff (2026-10-24).
 * sentHashFromFields, setSentHash, distroChannelSyncFromPayload,
 * distroGroupSyncFromPayload and groupEntriesOfPayload were already ours in
 * lib/retichat_field.js, lib/channel_sync.js and lib/group_sync.js; they are
 * named here as app.js knows them.
 *
 * Part of Retichat-js, under its MIT License (LICENSE at the repository root,
 * Copyright (c) 2026 jrl290).
 */

import * as msgpack from "./reticulum/msgpack.js";
import { MAX_NESTING } from "./lxmf/payload.js";
import { readHead, skipValue } from "./msgpack_raw.js";
import {
    topLevel, readGroupEntry, readStatuses, readPostId, readSentHash, setSentHash, keyIs,
    FIELD_RETICHAT, GROUP_ENTRIES, RF_GROUP_STATUSES, RF_GROUP_POST_ID, RF_SENT_HASH,
    RF_GROUP_ID, RF_GROUP_MEMBERS, RF_GROUP_NAME, RF_GROUP_ACTION, RF_GROUP_SENDER,
    RF_GROUP_RELAY_SEEN, RF_GROUP_RELAY_FOR, RF_GROUP_RELAY_DONE, RF_GROUP_MEMBER_KEYS,
} from "./retichat_field.js";
import { readChannelSync } from "./channel_sync.js";
import { readGroupSync, groupEntriesOfPayload, inviteMembers } from "./group_sync.js";

// ── Attachments ─────────────────────────────────────────────────────────────

/** LXMF's field numbers for what a message carries besides its text. */
export const FIELD_FILE_ATTACHMENTS = 0x05; // [[filename(str), data(bin)], ...]
export const FIELD_IMAGE = 0x06;            // [image_type(str), data(bin)]
export const FIELD_AUDIO = 0x07;            // [audio_mode(int), data(bin)]

/** The extensions shown as an image: iOS Attachment.isImage (Models.swift
 *  246-251), the list Android shows inline as well. Anything else is a file. */
export const IMAGE_EXTENSIONS = ["jpg", "jpeg", "png", "gif", "webp", "heic"];

const MIME_BY_EXTENSION = {
    jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif",
    webp: "image/webp", heic: "image/heic",
    pdf: "application/pdf", txt: "text/plain", json: "application/json", zip: "application/zip",
    ogg: "audio/ogg", opus: "audio/ogg", mp3: "audio/mpeg", m4a: "audio/mp4", wav: "audio/wav",
    mp4: "video/mp4", mov: "video/quicktime",
};

/** The lowercase extension of a filename, "" when it has none. */
export function extensionOf(name) {
    const s = String(name ?? "");
    const dot = s.lastIndexOf(".");
    return dot > 0 && dot < s.length - 1 ? s.slice(dot + 1).toLowerCase() : "";
}

/** A MIME type for a filename, by its extension. */
export function mimeForName(name) {
    return MIME_BY_EXTENSION[extensionOf(name)] ?? "application/octet-stream";
}

/** Whether a stored attachment is shown as an image: every FIELD_IMAGE,
 *  and a file whose name has one of iOS's image extensions. */
export function isImageAttachment({ name, field } = {}) {
    return field === FIELD_IMAGE || IMAGE_EXTENSIONS.includes(extensionOf(name));
}

/** The image types sent as FIELD_IMAGE: the ones MeshChat (a browser's
 *  <img>) and Sideband (Kivy) show inline. heic is not one of them. */
const SENT_IMAGE_TYPES = ["jpg", "jpeg", "png", "gif", "webp"];

/** Which outgoing attachment leaves as FIELD_IMAGE (0x06), which MeshChat
 *  and Sideband show inline (James, 2026-10-17; Retichat-ios #8; as 0x05 a
 *  photo was a download there): the LAST name whose extension is one of
 *  SENT_IMAGE_TYPES, with that extension as its type, or null when none is.
 *  The field holds one picture, so any others stay FIELD_FILE_ATTACHMENTS.
 *  The last one because a receiver that lists 0x05 and then 0x06
 *  (attachmentsFromFields, Android, iOS) then shows several photos in the
 *  order they were sent. Android: LxmfFields.outgoingImage; iOS:
 *  OutgoingImage.pick. */
export function outgoingImage(names) {
    for (let i = names.length - 1; i >= 0; i--) {
        const type = extensionOf(names[i]);
        if (SENT_IMAGE_TYPES.includes(type)) return { index: i, type };
    }
    return null;
}

/** Write an outgoing message's attachments, `[[name, bytes], ...]` in the
 *  order picked, into its `fields`: the outgoingImage one as FIELD_IMAGE
 *  `[type, bytes]`, the rest as FIELD_FILE_ATTACHMENTS. Every send writes
 *  them this way (app.js _sentHashFor, _propagateMessage, _sendPacket), so a
 *  message and its propagated copy pack the same, keys in the same order. */
export function setAttachmentFields(fields, attachments) {
    const image = outgoingImage(attachments.map(([name]) => name));
    const files = attachments.filter((_, i) => i !== image?.index);
    if (files.length) fields.set(FIELD_FILE_ATTACHMENTS, files);
    if (image) fields.set(FIELD_IMAGE, [image.type, attachments[image.index][1]]);
}

/** LXMF's audio modes: Codec2 0x01-0x09, Opus (in OGG) 0x10-0x19. */
function audioFile(mode) {
    if (Number.isInteger(mode) && mode >= 0x10 && mode <= 0x19) return { name: "audio.ogg", mime: "audio/ogg" };
    if (Number.isInteger(mode) && mode >= 0x01 && mode <= 0x09) return { name: "audio.c2", mime: "application/octet-stream" };
    return { name: "audio.bin", mime: "application/octet-stream" };
}

const asBytes = (v) => (v instanceof Uint8Array ? v : null);
const asText = (v) => {
    if (typeof v === "string") return v;
    if (v instanceof Uint8Array) return new TextDecoder().decode(v);
    return null;
};

/**
 * The attachments a received message carries, from its decoded fields map:
 *   FIELD_FILE_ATTACHMENTS 0x05 = [[filename, data], ...] — what iOS and
 *     Android send (iOS LxmfFieldsDecoder, Android LxmfFields.kt
 *     getFileAttachments: a filename that is neither str nor bin is
 *     "attachment.bin", a pair whose data is not bin is skipped);
 *   FIELD_IMAGE 0x06 = [image_type, data] — Sideband and MeshChat; its name
 *     is the image type as sent ("png");
 *   FIELD_AUDIO 0x07 = [audio_mode, data] — offered as a file.
 * The web shows 0x06 and offers 0x07 although iOS and Android read only 0x05:
 * showing what the sender sent outranks parity (James, 2026-09-30).
 *
 * Returns [{name, mime, bytes, field}]. It never throws: an entry that is not
 * of that shape is skipped and counted in the list's `skipped` property (not
 * enumerable), and the message keeps everything else — a hostile fields map
 * costs the attachments, never the message (Android dcc3e46, 702e5fb).
 */
export function attachmentsFromFields(fields) {
    const out = [];
    let skipped = 0;
    if (fields instanceof Map) {
        try {
            if (fields.has(FIELD_FILE_ATTACHMENTS)) {
                const files = fields.get(FIELD_FILE_ATTACHMENTS);
                if (!Array.isArray(files)) {
                    skipped++;
                } else {
                    for (const entry of files) {
                        const bytes = Array.isArray(entry) && entry.length >= 2 ? asBytes(entry[1]) : null;
                        if (!bytes) { skipped++; continue; }
                        const name = asText(entry[0]) || "attachment.bin";
                        out.push({ name, mime: mimeForName(name), bytes, field: FIELD_FILE_ATTACHMENTS });
                    }
                }
            }
            if (fields.has(FIELD_IMAGE)) {
                const image = fields.get(FIELD_IMAGE);
                const bytes = Array.isArray(image) && image.length >= 2 ? asBytes(image[1]) : null;
                if (!bytes) {
                    skipped++;
                } else {
                    const type = (asText(image[0]) || "").trim();
                    const ext = type.toLowerCase().replace(/^image\//, "");
                    out.push({
                        name: type || "image",
                        // The type is the sender's string, so the MIME type
                        // comes from our own table of raster images and is
                        // never built from it: "svg+xml" made image/svg+xml,
                        // a document whose script runs on this page's origin
                        // (and reads the identity key) when the image is
                        // opened in a tab. An <img> decodes a raster image
                        // whatever its blob type, so nothing is lost.
                        mime: MIME_BY_EXTENSION[ext]?.startsWith("image/") ? MIME_BY_EXTENSION[ext] : "application/octet-stream",
                        bytes,
                        field: FIELD_IMAGE,
                    });
                }
            }
            if (fields.has(FIELD_AUDIO)) {
                const audio = fields.get(FIELD_AUDIO);
                const bytes = Array.isArray(audio) && audio.length >= 2 ? asBytes(audio[1]) : null;
                if (!bytes) {
                    skipped++;
                } else {
                    out.push({ ...audioFile(Number(audio[0])), bytes, field: FIELD_AUDIO });
                }
            }
        } catch (e) {
            // A Map whose accessors throw: what was read so far stands.
            skipped++;
        }
    }
    Object.defineProperty(out, "skipped", { value: skipped, enumerable: false });
    return out;
}

/** True when the fields carry 0x05, 0x06 or 0x07, whatever is in them
 *  (LXMF-rust distro.rs carries_attachment, 06c40e1). */
export function carriesAttachment(fields) {
    if (!(fields instanceof Map)) return false;
    return fields.has(FIELD_FILE_ATTACHMENTS) || fields.has(FIELD_IMAGE) || fields.has(FIELD_AUDIO);
}

// ── Reactions ───────────────────────────────────────────────────────────────

/** LXMF 1.2.0's reactions (REACTIONS-DESIGN.md §1): a map in an
 *  otherwise-empty message. REACTION_TO is the bytes of the target (the
 *  full LXMF hash of a direct message; in a Group the 16 bytes of the
 *  post's id, §4), REACTION_CONTENT the reaction in UTF-8. Retichat reads
 *  an empty REACTION_CONTENT as the reactor taking theirs back (§2). */
export const FIELD_REACTION = 0x40;
export const REACTION_TO = 0x00;
export const REACTION_CONTENT = 0x01;
/** The most bytes a reaction's content has: a longer one is dropped (§3). */
export const REACTION_CONTENT_MAX = 64;

/** The position of the value of the first entry of the msgpack map at
 *  `pos` of `b` whose key is the integer `key` in any width (msgpack_raw.js
 *  readHead: a uint 64 is read by value; a float, a str or a negative key is
 *  never it), or -1. Throws when the bytes cannot be walked. */
function rawEntryAt(b, pos, key) {
    const map = readHead(b, pos);
    let at = map.end;
    for (let i = 0; i < map.count; i++) {
        const k = readHead(b, at);
        const valueAt = skipValue(b, at);
        if (k.kind === "int" && k.int === key) return valueAt;
        at = skipValue(b, valueAt);
    }
    return -1;
}

const lossyUtf8 = new TextDecoder("utf-8");

/**
 * The reaction a received message carries (REACTIONS-DESIGN.md §3), read
 * from the bytes of its packed payload [timestamp, title, content, fields,
 * ...] as every other field reader here reads a received message: the
 * field and the keys inside it by integer value in any width, never a
 * float; REACTION_TO and REACTION_CONTENT each a bin or a str (a str's
 * bytes as they came).
 *   null                       no FIELD_REACTION: not a reaction;
 *   { to, content }            a reaction: `to` the target's bytes, `content`
 *                              the reaction (UTF-8, invalid sequences
 *                              replaced), "" the reactor taking theirs back;
 *   { problem, notAMap: true } FIELD_REACTION is not a map: the message is
 *                              read as it always was (§3);
 *   { problem }                a reaction that is dropped: REACTION_TO or
 *                              REACTION_CONTENT missing or not bytes, or a
 *                              content over REACTION_CONTENT_MAX bytes.
 * Never throws: a payload whose bytes cannot be walked has no reaction.
 */
export function readReaction(packedPayload) {
    if (!(packedPayload instanceof Uint8Array)) return null;
    let at = -1;
    try {
        const b = packedPayload;
        const top = readHead(b, 0);
        if (top.kind !== "array" || top.count < 4) return null;
        let pos = top.end;
        for (let i = 0; i < 3; i++) pos = skipValue(b, pos);
        if (readHead(b, pos).kind !== "map") return null;
        at = rawEntryAt(b, pos, FIELD_REACTION);
        if (at < 0) return null;
        const field = readHead(b, at);
        if (field.kind !== "map") return { problem: `its field 0x40 is a ${field.kind}, not a map`, notAMap: true };
        const entry = (key) => {
            const valueAt = rawEntryAt(b, at, key);
            return valueAt < 0 ? null : readHead(b, valueAt);
        };
        const bytesOf = (head) => (head.kind === "bin" || head.kind === "str" ? head.raw : null);
        const toHead = entry(REACTION_TO);
        if (!toHead) return { problem: "it has no REACTION_TO" };
        const to = bytesOf(toHead);
        if (!to) return { problem: `its REACTION_TO is a ${toHead.kind}, not bytes` };
        const contentHead = entry(REACTION_CONTENT);
        if (!contentHead) return { problem: "it has no REACTION_CONTENT" };
        const content = bytesOf(contentHead);
        if (!content) return { problem: `its REACTION_CONTENT is a ${contentHead.kind}, not bytes` };
        if (content.length > REACTION_CONTENT_MAX) return { problem: `its content is ${content.length} bytes, more than ${REACTION_CONTENT_MAX}` };
        return { to: Uint8Array.from(to), content: lossyUtf8.decode(content) };
    } catch {
        return at < 0 ? null : { problem: "its field 0x40 cannot be read" };
    }
}

/** The reaction of a received message's packed payload (readReaction):
 *  null when it carries none. Every receive path asks this first. */
export const reactionOfPayload = readReaction;

/** The FIELD_REACTION value of an outgoing reaction to `to` (bytes): both
 *  entries bin, as LXMF 1.2.0 defines them, keys as positive fixints;
 *  `content` "" takes the sender's reaction back. Throws on a content over
 *  REACTION_CONTENT_MAX bytes, which every receiver would drop. */
export function reactionField(to, content) {
    if (!(to instanceof Uint8Array)) throw new TypeError("REACTION_TO is bytes");
    if (typeof content !== "string") throw new TypeError("a reaction's content is a string");
    const bytes = new TextEncoder().encode(content);
    if (bytes.length > REACTION_CONTENT_MAX) throw new RangeError(`a reaction's content is at most ${REACTION_CONTENT_MAX} bytes`);
    return new Map([[REACTION_TO, Uint8Array.from(to)], [REACTION_CONTENT, bytes]]);
}

// ── The custom triple and the Distro's control messages ─────────────────────

/** LXMF's custom fields: a type, its data, its metadata. */
export const FIELD_CUSTOM_TYPE = 0xFB;
export const FIELD_CUSTOM_DATA = 0xFC;
export const FIELD_CUSTOM_META = 0xFD;

/** FIELD_CUSTOM_TYPE value marking a distro identity transfer; the
 *  private key (128-char hex) travels in FIELD_CUSTOM_DATA. RFed SPEC
 *  §17.9. Field 0x0D is upstream's FIELD_EVENT and is never used for this. */
export const DISTRO_TRANSFER_TYPE = "rfed.distro.transfer";

/** FIELD_CUSTOM_TYPE value marking a sent-message copy (RFed SPEC §17.11).
 *  A device that sends as its distro D also propagates a copy to D so the
 *  other devices of D see what "I" said: FIELD_CUSTOM_DATA is the
 *  recipient's address, FIELD_CUSTOM_META the sending device's own
 *  lxmf.delivery address. Same constant as LXMF-rust distro.rs
 *  DISTRO_SENT_TYPE, which the Android and iOS clients read. */
export const DISTRO_SENT_TYPE = "rfed.distro.sent";

/** The FIELD_CUSTOM_TYPE prefix every Distro control message carries:
 *  the transfer (§17.9), the Distro Syncs of a send (§17.11), of a
 *  channel join or leave (§17.12) and of Group actions (§17.14,
 *  "rfed.distro.group"), and whatever kind a newer client adds. */
export const DISTRO_TYPE_PREFIX = "rfed.distro.";

/**
 * The text of custom field `field` (0xFB, 0xFC or 0xFD) of `fields`: a
 * msgpack str as it is, a bin as UTF-8 (invalid sequences replaced),
 * anything else (absent, nil, an int, a float, a bool, an array, a map)
 * null, as Android (LxmfFields.getString) and iOS (readStringOrBin) read
 * it. The field is found by its integer value (retichat_field.js
 * topLevel), so a uint 64 key read from the bytes (a BigInt) is the
 * field, as on both phones. Until 2026-10-11 any value was made text
 * here: 0xFC = 5 was the key "5", so a message with a group id was
 * taken for a transfer and lost where both phones file it in its group,
 * and an array holding the marker was the marker.
 */
export function customText(fields, field) {
    const value = topLevel(fields, field);
    if (typeof value === "string") return value;
    if (value instanceof Uint8Array) return new TextDecoder().decode(value);
    return null;
}

/** The FIELD_CUSTOM_TYPE of a Distro control message (DISTRO_TYPE_PREFIX),
 *  read as customText reads it; null for any other message. Such a
 *  message is never a direct message: a client that cannot act on it
 *  drops it (James, 2026-10-24: none may make a chat). */
export function distroControlType(fields) {
    if (!fields || !(fields instanceof Map)) return null;
    const type = customText(fields, FIELD_CUSTOM_TYPE);
    return type !== null && type.startsWith(DISTRO_TYPE_PREFIX) ? type : null;
}

/**
 * The distro private key (128-char hex) if these fields carry a distro
 * identity transfer, otherwise null. A transfer is recognised only by
 * FIELD_CUSTOM_TYPE == DISTRO_TRANSFER_TYPE; the key is FIELD_CUSTOM_DATA.
 * Both are read only from a msgpack str or bin (customText): a 0xFC of
 * another type is no key, and the message no transfer.
 * For a received message `fields` is routingFields(message), read from its
 * bytes with integer keys only, never msgpackr's map.
 */
export function distroTransferKeyFromFields(fields) {
    if (!fields || !(fields instanceof Map)) return null;
    if (customText(fields, FIELD_CUSTOM_TYPE) !== DISTRO_TRANSFER_TYPE) return null;
    return customText(fields, FIELD_CUSTOM_DATA);
}

/**
 * The RFed SPEC §17.11 sent-copy marker, or null when these fields carry
 * none. A copy is recognised only by FIELD_CUSTOM_TYPE == DISTRO_SENT_TYPE.
 *
 * Returns { toHex, byHex } once the type matches, mirroring LXMF-rust
 * distro.rs sent_to / sent_by exactly so all three clients judge a copy
 * the same way:
 *   - toHex is FIELD_CUSTOM_DATA lowercased, and only when that is exactly
 *     32 hex characters; otherwise null. "Marker present, toHex null"
 *     is how a receiver tells a malformed copy (drop and log) from an
 *     unmarked message (today's behaviour).
 *   - byHex is FIELD_CUSTOM_META lowercased, "" when absent. It is not
 *     format-checked: a malformed one simply never equals this device's
 *     own address.
 * Each is read only from a msgpack str or bin (customText), like
 * distroTransferKeyFromFields: a value of another type is none (an
 * array holding the marker is no marker, one holding a hash no
 * recipient and no sender), as LXMF-rust's text of such a value never
 * is the marker or 32 hex. For a received message `fields` is read
 * from its bytes with integer keys only (routingFields on the direct path,
 * LXMessage.groupFieldsOfPayload on the distro path), never msgpackr's
 * map: distro.rs reads integer keys only (as_u64).
 */
export function distroSentCopyFromFields(fields) {
    if (!fields || !(fields instanceof Map)) return null;
    if (customText(fields, FIELD_CUSTOM_TYPE) !== DISTRO_SENT_TYPE) return null;
    const to = (customText(fields, FIELD_CUSTOM_DATA) ?? "").toLowerCase();
    const by = (customText(fields, FIELD_CUSTOM_META) ?? "").toLowerCase();
    return {
        toHex: /^[0-9a-f]{32}$/.test(to) ? to : null,
        byHex: by,
    };
}

/**
 * The RFed SPEC §17.12 membership marker of a received message, read
 * from its packed payload bytes (lib/channel_sync.js readChannelSync):
 * null when it carries none; { byHex, sync: {op, name, atMs} | null,
 * problem } once FIELD_CUSTOM_TYPE is DISTRO_CHANNEL_TYPE, sync null when
 * FIELD_CUSTOM_DATA is unusable (dropped and logged, never shown). From
 * the bytes, not a decoded fields map, so an at_ms sent as a float is
 * refused here as LXMF-rust refuses it.
 */
export const distroChannelSyncFromPayload = readChannelSync;

/**
 * The RFed SPEC §17.14 group sync of a received message, read from its
 * packed payload bytes (lib/group_sync.js readGroupSync): null when
 * FIELD_CUSTOM_TYPE is not "rfed.distro.group"; otherwise the
 * GROUPS-DISTRO-DESIGN.md §7 group_sync object ({ by, problem, op,
 * group_id, at_ms, name, members, keys, creator, text, left }), `problem`
 * non-null when rule 4 refuses its form. Its second argument is D, which
 * `members` must name.
 */
export const distroGroupSyncFromPayload = readGroupSync;

/**
 * A received message's group entries read from its packed payload bytes
 * (lib/group_sync.js groupEntriesOfPayload), as LXMF-rust's unwrap reads
 * them over rmpv: they do not depend on msgpackr decoding the fields map,
 * which it refuses whole for an ext type it does not know. The distro
 * path classifies by these.
 */
export { groupEntriesOfPayload };

/** Key 12 (SENT_HASH) of a Distro Sync of a send's Retichat field: M's
 *  LXMF hash, 64 hex read lowercased, else null (REACTIONS-DESIGN.md
 *  §5.2; retichat_field.js readSentHash). `fields` is read from the bytes
 *  (LXMessage.groupFieldsOfPayload). */
export const sentHashFromFields = readSentHash;

/** Key 12 of an outgoing Distro Sync of a send's Retichat field, set to
 *  M's LXMF hash (64 hex; retichat_field.js setSentHash). */
export { setSentHash };

// ── A message's Group entries ───────────────────────────────────────────────

/** A group id as every client reads it (RFed SPEC §17.14): 32 hex characters. */
const HEX32 = /^[0-9a-fA-F]{32}$/;

/**
 * The fields a message is classified by (sent copy, transfer, group, DM),
 * from its two field maps: for a received message, `groupFields`, its group
 * entries and the custom triple 0xFB-0xFD read from its bytes under integer
 * keys only (LXMessage.groupFieldsOfPayload); for one built here, which has
 * no `groupFields`, its `fields`. Every classification of a received message
 * on the direct path reads these (LXMRouter, the privacy filter, app.js's
 * message handler), never msgpackr's `fields`.
 */
export function routingFields(message) {
    return message?.groupFields instanceof Map ? message.groupFields : message?.fields;
}

/**
 * Extract group metadata from LXMF message fields.
 * Returns null if not a group message, or { groupId, groupName, groupAction,
 * groupSender, members, relayFor, relaySeen, relayDone, memberKeys }.
 *
 * Every entry is read by LXMF-rust/DISPLAY_NAMES.md §10 (retichat_field.js
 * readGroupEntry): from the Retichat field 0xD1 (keys 1-9) when it holds the
 * entry with its type, otherwise from the old top-level field 0xA0-0xA8, one
 * entry at a time. Types are strict, as on every other client: a str entry
 * is a msgpack str (bin is not), relay_done a msgpack bool. A message is a
 * group message when it has a group id; a Map at 0xD1 is never read as one.
 * An id of 32 hex characters is read lowercased, as every client reads it
 * (RFed SPEC §17.14; LXMessage.groupIdRefusal refuses a received message
 * whose GROUP_ID is anything else).
 * `statuses` is key 10 of the Retichat field (a `status`'s GROUP_STATUSES),
 * the array as decoded or null: it has no old field, so no other form is read.
 * `postId` is key 11 (GROUP_POST_ID), 32 hex lowercased, or null.
 */
export function extractGroupFields(fields) {
    if (!fields || !(fields instanceof Map)) return null;
    const id = readGroupEntry(fields, RF_GROUP_ID);
    if (id == null) return null;
    const groupId = typeof id === "string" && HEX32.test(id) ? id.toLowerCase() : id;

    const toMembers = (s) => {
        if (!s) return [];
        return s.split(',').map(h => h.trim()).filter(h => h.length === 32);
    };
    const toMemberKeys = (s) => {
        if (!s) return new Map();
        const entries = s.split(',').map(entry => entry.trim()).filter(Boolean);
        const keys = new Map();
        for (const entry of entries) {
            const separator = entry.indexOf(':');
            if (separator < 0) continue;
            const hash = entry.slice(0, separator).toLowerCase();
            const publicKey = entry.slice(separator + 1);
            if (/^[0-9a-f]{32}$/.test(hash) && /^[A-Za-z0-9+/]{86}==$/.test(publicKey)) {
                keys.set(hash, publicKey);
            }
        }
        return keys;
    };

    return {
        groupId,
        groupName: readGroupEntry(fields, RF_GROUP_NAME),
        groupAction: readGroupEntry(fields, RF_GROUP_ACTION),
        groupSender: readGroupEntry(fields, RF_GROUP_SENDER),
        // The invite parser of every client (lib/group_sync.js
        // inviteMembers: trimmed of Unicode Zs and U+0009 only, 32 lowercase
        // hex, the first of each), so a list names D here exactly when it
        // does on the phones (GROUPS-DISTRO-DESIGN.md §9.3, §11.1 rule 4).
        // Until 2026-10-10 it was trim() and any 32 characters: a D wrapped
        // in a newline, or in uppercase, was listed here and not there.
        members: inviteMembers(readGroupEntry(fields, RF_GROUP_MEMBERS)),
        // The csv exactly as it came, which a D-group's accept sync carries
        // (GROUPS-DISTRO-DESIGN.md §10.2 `members`); null when none.
        membersCsv: typeof readGroupEntry(fields, RF_GROUP_MEMBERS) === "string" ? readGroupEntry(fields, RF_GROUP_MEMBERS) : null,
        relayFor: readGroupEntry(fields, RF_GROUP_RELAY_FOR),
        relaySeen: toMembers(readGroupEntry(fields, RF_GROUP_RELAY_SEEN)),
        relayDone: readGroupEntry(fields, RF_GROUP_RELAY_DONE),
        memberKeys: toMemberKeys(readGroupEntry(fields, RF_GROUP_MEMBER_KEYS)),
        statuses: readStatuses(fields),
        // Key 11 of the Retichat field, a post's id (REACTIONS-DESIGN.md §4):
        // 32 hex read lowercased, null when absent or anything else (a post
        // from a client older than reactions, a control message).
        postId: readPostId(fields),
    };
}

/**
 * The group metadata (extractGroupFields) of `message`: for a received one
 * (LXMessage.fromBytes), from its group entries as its bytes hold them
 * (groupFields, groupFieldsOfPayload); for one built here, which has no
 * bytes yet and whose fields Map cannot repeat a key, from its fields. Every
 * receive path reads a message's group entries through this: the direct
 * path, the distro path, the privacy filter and a `status`'s elements
 * (app.js). null when it is no group message.
 */
export function groupInfo(message) {
    return extractGroupFields(routingFields(message));
}

// ── A message's Group entries, read from its bytes ──────────────────────────

/**
 * The JS value msgpackr gives the integer map key at `pos` (`head` is
 * readHead's), or undefined for any other key: a number for every int width
 * but the two 64-bit ones, which msgpackr hands back as a BigInt. Only a
 * msgpack integer is a field number, as LXMF-rust (key_is, as_u64), Android
 * (LxmfFields.readMap keeps Long keys) and iOS (readKey) read one, and as
 * lib/group_sync.js reads the distro path: a float key is no field, even an
 * integral one (float 64 160.0 is not 0xA0, nor 1.0 inside 0xD1 key 1).
 * Until 2026-10-11 a float key was read here by its value, so the same
 * bytes were a group message, or refused, on the web and a DM on both
 * phones. A key that is no integer never matches a field
 * (retichat_field.js keyIs).
 */
function numericKey(b, pos, head) {
    const t = b[pos];
    const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
    if (t === 0xcf) return view.getBigUint64(pos + 1);
    if (t === 0xd3) return view.getBigInt64(pos + 1);
    if (head.kind === "int") return head.int;
    return undefined;
}

/** What a group entry's value is when msgpackr cannot decode it (an ext of
 *  a type it does not know, inside the value or as the value): no str, no
 *  bool, no map and no array, so every typed reader takes it as an entry
 *  of the wrong type, and the entry is still there (a GROUP_ID of it still
 *  makes a group message, with no id). */
const UNDECODABLE = Object.freeze({ undecodable: true });

/** The value whose bytes are `b[from, to)`, decoded (lib/reticulum's
 *  msgpack, to the depth a payload may reach), or UNDECODABLE. */
function decodeValue(b, from, to) {
    try {
        return msgpack.decode(b.subarray(from, to), { maxDepth: MAX_NESTING });
    } catch {
        return UNDECODABLE;
    }
}

/**
 * The entries of the msgpack map at `pos` whose keys are one of the
 * integers `wanted`, decoded, in a Map shaped as msgpackr shapes one (its
 * keys as msgpackr gives them, in the order met). FIELD_RETICHAT, when
 * wanted, is the Map of its own entries whose keys are in `inner`, or null
 * when it is no map: a 0xD1 that is no map is ignored whole. Every other
 * entry is skipped by its length, unread, and a value msgpackr cannot decode
 * (an unknown ext) costs only itself (UNDECODABLE), never the map. null when
 * the value at `pos` is not a map.
 *
 * A map that repeats a key never reaches it from the parse: the payload is
 * refused whole first (LXMessage.decodePayload; RFed SPEC §17.14 "Repeated
 * keys"). The router's look (LXMessage.peekGroupFields) runs before the
 * parse; there a key's first entry is taken, and the parse that follows
 * refuses the payload.
 */
export function pickEntries(b, pos, wanted, inner = []) {
    const head = readHead(b, pos);
    if (head.kind !== "map") return null;
    const picked = new Map();
    const taken = new Set();
    let at = head.end;
    for (let i = 0; i < head.count; i++) {
        const key = numericKey(b, at, readHead(b, at));
        const valueAt = skipValue(b, at);
        const end = skipValue(b, valueAt);
        const field = key === undefined ? undefined : wanted.find((w) => keyIs(key, w));
        if (field !== undefined && !taken.has(field)) {
            taken.add(field);
            picked.set(key, field === FIELD_RETICHAT ? pickEntries(b, valueAt, inner) : decodeValue(b, valueAt, end));
        }
        at = end;
    }
    return picked;
}

/** The fields map of a packed LXMF payload ([timestamp, title, content,
 *  fields, ...]): its offset, or null when the payload is no such list. */
export function fieldsOffset(b) {
    const top = readHead(b, 0);
    if (top.kind !== "array" || top.count < 4) return null;
    let pos = top.end;
    for (let i = 0; i < 3; i++) pos = skipValue(b, pos);
    return pos;
}

/** Every top-level field a received message is classified by: the
 *  Retichat field 0xD1 and the old 0xA0-0xA8, which hold its group
 *  entries, and the custom triple 0xFB-0xFD, which holds a distro marker
 *  (the distro path's lib/group_sync.js groupEntriesOf reads no group
 *  entry beside one), a transfer (distroTransferKeyFromFields) or a
 *  sent copy (distroSentCopyFromFields); and the group keys inside
 *  0xD1, 1-9 and 10 (GROUP_STATUSES), with 11 (a Group post's id) and 12 (a
 *  Distro Sync of a send's SENT_HASH, sentHashFromFields). */
const GROUP_FIELD_NUMBERS = [FIELD_RETICHAT, ...GROUP_ENTRIES.map((e) => e.legacy), FIELD_CUSTOM_TYPE, FIELD_CUSTOM_DATA, FIELD_CUSTOM_META];
const RETICHAT_GROUP_KEYS = [...GROUP_ENTRIES.map((e) => e.key), RF_GROUP_STATUSES, RF_GROUP_POST_ID, RF_SENT_HASH];

/**
 * A received message's group entries, read from the bytes of its packed
 * payload ([timestamp, title, content, fields, ...]) and never from
 * msgpackr's decoding (RFed SPEC §17.14): a Map holding only the top-level
 * 0xA0-0xA8, the custom triple 0xFB-0xFD and the Retichat field 0xD1 (its
 * keys 1-10), each under an integer key only (numericKey: a float key is no
 * field), shaped as msgpackr shapes a fields map, so every reader of group
 * entries (extractGroupFields, LXMessage.carriedSenderKey, lib/group_sync.js
 * groupEntriesOf) and of the custom triple (distroTransferKeyFromFields,
 * distroSentCopyFromFields) reads it as it reads the decoded fields.
 * msgpackr refuses a whole map that holds an ext of a type it does not
 * know; LXMF-rust, the phones' unwrap and lib/group_sync.js
 * readGroupEntries (the distro path's classification) skip the ext, so a
 * message read from msgpackr's map would be a group message there and none
 * here. msgpackr also gives an integral float key as the number it equals,
 * and a uint 64 key as a BigInt, so its map has 0xFB for the float 251.0
 * and none for the uint 64 251; every other client reads it the other way.
 * An empty Map when the payload has no fields map or its bytes cannot be
 * walked, as msgpackr then gives no fields. Read after the parse has refused
 * a payload that repeats a key (LXMessage.decodePayload).
 */
export function groupFieldsOfPayload(packedPayload) {
    try {
        const b = packedPayload instanceof Uint8Array ? packedPayload : Uint8Array.from(packedPayload ?? []);
        const pos = fieldsOffset(b);
        if (pos === null) return new Map();
        return pickEntries(b, pos, GROUP_FIELD_NUMBERS, RETICHAT_GROUP_KEYS) ?? new Map();
    } catch {
        return new Map();
    }
}
