/**
 * RFed version 3 (RFed-spec-next RFed.md §5.5) sends Distro Sync as
 * `/distro/sync` on rfed.link: the mark `rfed.distro.sync`, the message for
 * the distro as LXMF would upload it, and LXMF's stamp over both (lib/rfed.js
 * distroSyncMessage; app.js _buildDistroSync). This file makes that message
 * (`sealed` below), once, when it is owed: sealForSync, the web's twin of
 * LXMF-rust src/distro.rs seal_for_sync (DISTRO-SYNC-PROOF-DESIGN.md §5.1,
 * approved by James, 2026-10-10).
 *
 * A device's own uploads to its distro D, the §17.11 sent copy and the
 * §17.12 membership message C (both kinds: James, 2026-10-10, Q1), are
 * sealed for D:
 *
 *   sealed    = D_hash(16) | D.encrypt(packed[16..])
 *
 * The message is sealed once, when it is owed (app.js _sendDistroSentCopy,
 * _sendDistroChannelSync), and every upload of it carries the same sealed
 * bytes: only the stamp is made again (app.js _buildDistroSync). So a
 * re-upload is byte-identical where it matters, and RFed holds it under the
 * same id and fans it out once.
 *
 * Nothing here touches a Node-only global at module load.
 */

import { Buffer } from "./buffer_global.js";
import { addressOf } from "./hashes.js";

const DEST_HASH_LEN = 16;
// What follows the destination hash in a packed LXMF message before its
// payload: the source hash and the signature (LXMF-rust distro.rs).
const LXMF_HEADER_LEN = 16 + 64;

const bytes = (b) => Buffer.from(b);

/**
 * Seal `packed`, an LXMF message D packed and signed to itself
 * (`D_hash | src | signature | payload`), for distro sync: encrypt it to D
 * once. Returns `{ sealed }`.
 *
 * Rejects, with nothing made, when `identity` (a lib/reticulum Identity)
 * holds no private key, or when `packed` is too short to be an LXMF message
 * or is not addressed to D. The page then owes the message without it, says
 * so as an error, and builds it as before (design §5.1).
 */
export async function sealForSync(identity, packed) {
    let own = null;
    try {
        own = identity?.privateKey ?? null;
    } catch {
        own = null;
    }
    if (!own?.length) throw new Error("the distro identity has no private key");
    const message = bytes(packed);
    if (message.length <= DEST_HASH_LEN + LXMF_HEADER_LEN) {
        throw new Error(`a packed LXMF message is longer than ${DEST_HASH_LEN + LXMF_HEADER_LEN} bytes, this is ${message.length}`);
    }
    const dHash = Buffer.from(addressOf(identity.publicKey, "lxmf.delivery"));
    if (!message.subarray(0, DEST_HASH_LEN).equals(dHash)) throw new Error("the packed message is not addressed to the distro");

    // Encrypted once: every upload of the entry carries these bytes.
    const sealed = Buffer.concat([dHash, await identity.encrypt(message.subarray(DEST_HASH_LEN))]);
    return { sealed };
}
