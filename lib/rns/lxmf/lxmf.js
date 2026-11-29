import MsgPack from "../msgpack.js";
import { announceNameFromAppData, stripOwnHashSuffix } from "../../display_name.js";
import { FIELD_RETICHAT, readSentHash, setSentHash } from "../../retichat_field.js";
import {
    FIELD_FILE_ATTACHMENTS, FIELD_IMAGE, FIELD_AUDIO, IMAGE_EXTENSIONS,
    FIELD_REACTION, REACTION_TO, REACTION_CONTENT, REACTION_CONTENT_MAX,
    FIELD_CUSTOM_TYPE, FIELD_CUSTOM_DATA, FIELD_CUSTOM_META,
    DISTRO_TRANSFER_TYPE, DISTRO_SENT_TYPE, DISTRO_TYPE_PREFIX,
    extensionOf, mimeForName, isImageAttachment, outgoingImage, setAttachmentFields,
    attachmentsFromFields, carriesAttachment, readReaction, reactionField,
    customText, distroControlType, distroTransferKeyFromFields, distroSentCopyFromFields,
} from "../../message_fields.js";
import { DISTRO_CHANNEL_TYPE, readChannelSync } from "../../channel_sync.js";
import { readGroupSync, groupEntriesOf, groupEntriesOfPayload } from "../../group_sync.js";

/** The OLD top-level fields of the group chat protocol, 0xA0-0xA8.
 *  LXMF-rust/DISPLAY_NAMES.md §10: group entries move to keys 1-9 of the
 *  Retichat field 0xD1. Read and write them only through retichat_field.js
 *  (readGroupEntry / applyGroupFields), which take either form; these
 *  numbers remain for that transition. */
export const GROUP_FIELDS = {
    GROUP_ID:       0xA0,  // groupId — 32-char hex
    GROUP_MEMBERS:  0xA1,  // groupMembers — comma-separated hex hashes (invite only)
    GROUP_NAME:     0xA2,  // groupName — UTF-8
    GROUP_ACTION:   0xA3,  // groupAction — "invite" | "accept" | "leave" | "relay_req" | "relay_done" | "status"
    GROUP_SENDER:   0xA4,  // groupSender — original sender hex (may differ from LXMF src)
    GROUP_RELAY_SEEN: 0xA5, // groupRelaySeen — comma-sep hashes already delivered
    GROUP_RELAY_FOR:  0xA6, // groupRelayFor — hash being relayed for
    GROUP_RELAY_DONE: 0xA7, // groupRelayDone — bool
    GROUP_MEMBER_KEYS: 0xA8, // groupMemberKeys — one hash:base64-public-key pair per invite chunk
};

/** LXMF's ticket field (LXMF_BEHAVIOUR.md §8.2, §9). */
export const FIELD_TICKET = 0x0C;

/** Retichat's own helpers, in lib/message_fields.js since 2026-11-29 (that
 *  file names the commit each came from), exported from here as before. */
export {
    FIELD_FILE_ATTACHMENTS, FIELD_IMAGE, FIELD_AUDIO, IMAGE_EXTENSIONS,
    FIELD_REACTION, REACTION_TO, REACTION_CONTENT, REACTION_CONTENT_MAX,
    extensionOf, mimeForName, isImageAttachment, outgoingImage, setAttachmentFields,
    attachmentsFromFields, carriesAttachment, readReaction, reactionField,
};

class LXMF {

    static FIELD_FILE_ATTACHMENTS = FIELD_FILE_ATTACHMENTS;
    static FIELD_IMAGE = FIELD_IMAGE;
    static FIELD_AUDIO = FIELD_AUDIO;
    static FIELD_TICKET = FIELD_TICKET;

    /** See attachmentsFromFields. */
    static attachmentsFromFields(fields) {
        return attachmentsFromFields(fields);
    }

    /**
     * A delivery notification: a message with a ticket (0x0C), no content
     * and no attachment; the apps drop anything so flagged. The web sent
     * such a reply to every ticketed link message until 2026-10-01, never
     * one that parsed (lxmf_router.js handleLinkPayload: LXMF has no ticket
     * reply, it remembers the ticket). A message carrying 0x05, 0x06 or
     * 0x07 is always a message, never a notification, ticket or not: LXMF-rust distro.rs
     * is_delivery_notification since 06c40e1, where a captionless photo from
     * a sender that includes its ticket (LXMF include_ticket) vanished.
     */
    static isDeliveryNotification(fields, content) {
        if (!(fields instanceof Map) || !fields.has(FIELD_TICKET) || fields.get(FIELD_TICKET) == null) return false;
        if (content != null && String(content).length > 0) return false;
        return !carriesAttachment(fields);
    }

    /**
     * This client's own ticket in a fields map, or null. The web sends 8
     * random bytes as 16 lowercase hex characters, a msgpack str
     * (app.js _sendPacket), and a reply carries it back as it came; one
     * that comes back as 8 bytes of bin is read as their hex. Anything else
     * — the reference's [expires, ticket(16 bytes)] (LXMF include_ticket)
     * above all — is not one of ours and must never be looked up as one.
     */
    static webTicket(fields) {
        if (!(fields instanceof Map)) return null;
        const v = fields.get(FIELD_TICKET);
        if (typeof v === "string") return /^[0-9a-f]{16}$/.test(v) ? v : null;
        if (v instanceof Uint8Array && v.length === 8) {
            return Array.from(v, (b) => b.toString(16).padStart(2, "0")).join("");
        }
        return null;
    }

    /** Upstream LXMF custom-field pair (LXMF.FIELD_CUSTOM_TYPE / _DATA). */
    static FIELD_CUSTOM_TYPE = FIELD_CUSTOM_TYPE;
    static FIELD_CUSTOM_DATA = FIELD_CUSTOM_DATA;

    /** FIELD_CUSTOM_TYPE value marking a distro identity transfer; the
     *  private key (128-char hex) travels in FIELD_CUSTOM_DATA. RFed SPEC
     *  §17.9. Field 0x0D is upstream's FIELD_EVENT and is never used for this. */
    static DISTRO_TRANSFER_TYPE = DISTRO_TRANSFER_TYPE;

    /** Upstream LXMF.FIELD_CUSTOM_META, completing the custom-field triple. */
    static FIELD_CUSTOM_META = FIELD_CUSTOM_META;

    /** FIELD_CUSTOM_TYPE value marking a sent-message copy (RFed SPEC §17.11).
     *  A device that sends as its distro D also propagates a copy to D so the
     *  other devices of D see what "I" said: FIELD_CUSTOM_DATA is the
     *  recipient's address, FIELD_CUSTOM_META the sending device's own
     *  lxmf.delivery address. Same constant as LXMF-rust distro.rs
     *  DISTRO_SENT_TYPE, which the Android and iOS clients read. */
    static DISTRO_SENT_TYPE = DISTRO_SENT_TYPE;

    /** FIELD_CUSTOM_TYPE value marking a channel membership message (RFed
     *  SPEC §17.12): a device holding distro D that joins or leaves a channel
     *  by the user's own action sends one to D, and every sibling joins or
     *  leaves it too. FIELD_CUSTOM_DATA is [op, name, at_ms], FIELD_CUSTOM_META
     *  the sending device's own lxmf.delivery address (lib/channel_sync.js).
     *  The string SPEC §17.12's index gives LXMF-rust distro.rs as
     *  DISTRO_CHANNEL_TYPE, for the phones. */
    static DISTRO_CHANNEL_TYPE = DISTRO_CHANNEL_TYPE;

    /** The FIELD_CUSTOM_TYPE prefix every Distro control message carries:
     *  the transfer (§17.9), the Distro Syncs of a send (§17.11), of a
     *  channel join or leave (§17.12) and of Group actions (§17.14,
     *  "rfed.distro.group"), and whatever kind a newer client adds. */
    static DISTRO_TYPE_PREFIX = DISTRO_TYPE_PREFIX;

    /** The FIELD_CUSTOM_TYPE of a Distro control message (DISTRO_TYPE_PREFIX),
     *  read as customText reads it; null for any other message. Such a
     *  message is never a direct message: a client that cannot act on it
     *  drops it (James, 2026-10-24: none may make a chat). */
    static distroControlType(fields) {
        return distroControlType(fields);
    }

    /** supported_functionality entry marking an rfed distro address in its
     *  lxmf.delivery announce. RFed SPEC §17.10. */
    static SF_RFED_DISTRO = 0xD0;

    /** Field 0xD1, FIELD_RETICHAT (LXMF-rust/DISPLAY_NAMES.md §2.1, §10): a
     *  map whose key 0 is the display name and keys 1-9 the group entries.
     *  The retired 0x10 (FIELD_SENDER_NAME) is neither sent nor read. */
    static FIELD_RETICHAT = FIELD_RETICHAT;

    /** LXMF 1.2.0's reaction field and its keys (REACTIONS-DESIGN.md §1). */
    static FIELD_REACTION = FIELD_REACTION;
    static REACTION_TO = REACTION_TO;
    static REACTION_CONTENT = REACTION_CONTENT;
    static REACTION_CONTENT_MAX = REACTION_CONTENT_MAX;

    /** The reaction of a received message's packed payload (readReaction):
     *  null when it carries none. Every receive path asks this first. */
    static reactionOfPayload(packedPayload) {
        return readReaction(packedPayload);
    }

    /** The FIELD_REACTION value of an outgoing reaction (reactionField). */
    static reactionField(to, content) {
        return reactionField(to, content);
    }

    /** Key 12 (SENT_HASH) of a Distro Sync of a send's Retichat field: M's
     *  LXMF hash, 64 hex read lowercased, else null (REACTIONS-DESIGN.md
     *  §5.2). `fields` is read from the bytes (groupFieldsOfPayload). */
    static sentHashFromFields(fields) {
        return readSentHash(fields);
    }

    /** Key 12 of an outgoing Distro Sync of a send's Retichat field, set to
     *  M's LXMF hash (64 hex; retichat_field.js setSentHash). */
    static setSentHash(fields, hash) {
        return setSentHash(fields, hash);
    }

    /**
     * The announce name in lxmf.delivery app_data (DISPLAY_NAMES.md §2.2,
     * §5.1): the first element of the 0.5.0+ list, or the whole of the
     * original raw format, cleaned (§3), "Anonymous Peer" as none. null when
     * the announce carries no name. With `destHash`, the announcing
     * destination's hash, the old web announce suffix is stripped (§5.4,
     * stripOwnHashSuffix): until 2026-09-23 the web announced "<name> (" +
     * the first 12 hex of that hash + ")".
     */
    static displayNameFromAppData(appData, destHash = null) {
        return stripOwnHashSuffix(announceNameFromAppData(appData), destHash);
    }

    /**
     * True iff the announce app_data is an LXMF 0.5.0+ list whose third
     * element (supported_functionality) is a list containing SF_RFED_DISTRO.
     * The announce is the only source of truth for "this is a distro".
     */
    static distroFromAppData(appData) {
        try {

            // ensure app data provided
            if(appData == null || appData.length === 0){
                return false;
            }

            // only the version 0.5.0+ list format can carry the flag
            if(!((appData[0] >= 0x90 && appData[0] <= 0x9f) || appData[0] === 0xdc)){
                return false;
            }

            const unpacked = MsgPack.unpack(appData);
            if(!Array.isArray(unpacked) || unpacked.length < 3) return false;
            const functionality = unpacked[2];
            if(!Array.isArray(functionality)) return false;
            return functionality.includes(LXMF.SF_RFED_DISTRO);

        } catch(e) {
            return false;
        }
    }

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
    static customText(fields, field) {
        return customText(fields, field);
    }

    /**
     * The distro private key (128-char hex) if these fields carry a distro
     * identity transfer, otherwise null. A transfer is recognised only by
     * FIELD_CUSTOM_TYPE == DISTRO_TRANSFER_TYPE; the key is FIELD_CUSTOM_DATA.
     * Both are read only from a msgpack str or bin (customText): a 0xFC of
     * another type is no key, and the message no transfer.
     * For a received message `fields` is LXMessage.routingFields(message),
     * read from its bytes with integer keys only, never msgpackr's map.
     */
    static distroTransferKeyFromFields(fields) {
        return distroTransferKeyFromFields(fields);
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
     * from its bytes with integer keys only (LXMessage.routingFields on
     * the direct path, LXMessage.groupFieldsOfPayload on the distro path),
     * never msgpackr's map: distro.rs reads integer keys only (as_u64).
     */
    static distroSentCopyFromFields(fields) {
        return distroSentCopyFromFields(fields);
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
    static distroChannelSyncFromPayload(packedPayload) {
        return readChannelSync(packedPayload);
    }

    /**
     * The RFed SPEC §17.14 group sync of a received message, read from its
     * packed payload bytes (lib/group_sync.js readGroupSync): null when
     * FIELD_CUSTOM_TYPE is not "rfed.distro.group"; otherwise the
     * GROUPS-DISTRO-DESIGN.md §7 group_sync object ({ by, problem, op,
     * group_id, at_ms, name, members, keys, creator, text, left }), `problem`
     * non-null when rule 4 refuses its form. `dHex` is D, which `members`
     * must name.
     */
    static distroGroupSyncFromPayload(packedPayload, dHex) {
        return readGroupSync(packedPayload, dHex);
    }

    /**
     * A received message's group entries as the distro unwrap reports them
     * (GROUPS-DISTRO-DESIGN.md §7; lib/group_sync.js groupEntriesOf):
     * { has_group_id, group_id, group_action, group_name }. has_group_id is
     * true for a GROUP_ID in either form, of any type, unless a distro
     * marker is present; group_id is null unless it is 32 hex, lowercased.
     * has_group_id, not group_id, routes a message to the group branch.
     * `fields` is a received message's groupFields (LXMessage.fromBytes:
     * read from its bytes), never msgpackr's map of it, which keeps the last
     * of a repeated key (RFed SPEC §17.14 "Repeated keys").
     */
    static groupEntriesOf(fields) {
        return groupEntriesOf(fields);
    }

    /**
     * The same group entries read from a received message's packed payload
     * bytes (lib/group_sync.js groupEntriesOfPayload), as LXMF-rust's unwrap
     * reads them over rmpv: they do not depend on msgpackr decoding the
     * fields map, which it refuses whole for an ext type it does not know.
     * The distro path classifies by these.
     */
    static groupEntriesOfPayload(packedPayload) {
        return groupEntriesOfPayload(packedPayload);
    }

}

export default LXMF;
