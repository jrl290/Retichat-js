/**
 * REGRESSION GUARD — a propagated message larger than one link packet.
 *
 * LXMF/LXMRouter.py's propagation transfer sends an upload that fits the link
 * MDU as one packet and anything larger as a Resource on the propagation
 * link. Until 2026-09-22 both upload sites in app.js (the live send and the
 * deferred flush) built one Packet unconditionally; Packet.pack() threw over
 * the MDU inside a timer callback, so a long message to a distro address
 * (which always propagates) never left the browser and nothing was logged.
 * Found by test-harnesses/staging/stage_large.mjs.
 *
 * app.js cannot be imported under Node (its module graph needs the browser
 * importmap), so this reads the source: every propagation upload site must
 * branch on Link.MDU to link.sendResource() before it builds a Packet.
 *
 * What a device owes its distro (the §17.11 sent-copy, the §17.12 membership
 * message and the §17.14 group sync) was the fourth site until RFed version
 * 3: since then it is no LXMF upload on the propagation link but Distro Sync,
 * `/distro/sync` on rfed.link (RFed-spec-next RFed.md §5.5), built in one
 * place (_uploadOwed, _buildDistroSync) and sent in one (_uploadForDistro)
 * as a request, which the link itself sends as one packet when it fits the
 * MDU and as a request Resource when it does not (lib/rns/link.js, RNS/Link.py
 * request()). So the last two tests pin that hand-off instead of a branch of
 * the page's own.
 *
 * Run: node --test propagation_upload_mdu.test.mjs
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const source = await readFile(new URL("./app.js", import.meta.url), "utf8");
const linkSource = await readFile(new URL("./lib/rns/link.js", import.meta.url), "utf8");

/** Every place the app builds a propagation upload from `_buildPropagationPacked`. */
function uploadSites() {
    const sites = [];
    let from = 0;
    for (;;) {
        const i = source.indexOf("await this._buildPropagationPacked(", from);
        if (i === -1) break;
        sites.push(i);
        from = i + 1;
    }
    return sites;
}

/** The method each place is in: the last method header before it. */
const owner = (at) => [...source.slice(0, at).matchAll(/\n    (?:async )?([_A-Za-z]\w*)\([^)\n]*\) \{/g)].at(-1)?.[1];

/** The source of the method with this exact signature, in `text` (app.js unless given). */
function method(signature, text = source) {
    const start = text.indexOf(`\n    ${signature} {`);
    assert.notEqual(start, -1, `${signature} is missing`);
    // After the whole signature, whose defaults may hold braces ({}).
    const open = text.indexOf("{", start + `\n    ${signature}`.length);
    let depth = 0;
    for (let i = open; i < text.length; i++) {
        if (text[i] === "{") depth++;
        else if (text[i] === "}" && --depth === 0) return text.slice(open, i + 1);
    }
    throw new Error(`could not brace-match ${signature}`);
}

test("all three propagation upload sites exist, and what the distro is owed is not one of them", () => {
    // The live send path and the deferred flush both upload a DM's copy
    // through _propagateMessage, so one site covers both; a DM reaction's
    // propagated copy (_dispatchReaction, REACTIONS-DESIGN.md §2) and the
    // group fallback are the other two. The distro's uploads, the fourth
    // until RFed version 3, go as Distro Sync on rfed.link now.
    assert.deepEqual(uploadSites().map(owner), ["_dispatchReaction", "_propagateMessage", "_sendGroupPropagationFallback"],
        "a DM reaction's propagated copy, the DM propagated copy and the group fallback");
    assert.doesNotMatch(method("async _uploadOwed(link, entry, comingUp = null)"), /_buildPropagationPacked/,
        "what the distro is owed is built as Distro Sync (_buildDistroSync), never as an LXMF upload");
    assert.match(source, /\n {4}async _buildPropagationPacked\(lxmfPacked, peerPublicKeyHex\) \{/,
        "the propagation upload is a DM's alone: no sealed message and no Distro Sync proof (the proof's third element went with version 3)");
});

/** Where a packet of the upload is built or sent, or the upload is handed
 *  to _uploadForDistro, after `from`. */
const PACKET_PATHS = ["new Packet()", "link.send(propagationPacked)", "link.newLinkPacket(Packet.NONE, propagationPacked)"];
const HANDOFF = "this._uploadForDistro(";

/** The over-MDU branch comes before the packet path in `window`, uses
 *  link.sendResource (or _sendWithProgress, which hands it the upload and
 *  reports its progress), and leaves the packet path. */
function assertResourceFirst(window, where) {
    assert.match(window, /propagationPacked\.length > Link\.MDU/, `${where}: no MDU branch before the packet`);
    assert.match(window, /link\.sendResource\(propagationPacked(?:\)|, \{)|this\._sendWithProgress\(link, propagationPacked,/,
        `${where}: the over-MDU branch must use link.sendResource`);
    assert.match(window, /\n\s+return( null| "resource"| upload)?;\n/, `${where}: the Resource branch must not fall through to the packet`);
}

test("each propagation upload sends over the MDU as a Resource, before any packet is built", () => {
    for (const site of uploadSites()) {
        // The window between building the upload and building/sending a packet.
        const next = [...PACKET_PATHS, HANDOFF]
            .map((needle) => ({ needle, at: source.indexOf(needle, site) }))
            .filter(({ at }) => at !== -1)
            .sort((x, y) => x.at - y.at)[0];
        assert.ok(next, `site at ${site}: no packet path found after it`);
        assert.notEqual(next.needle, HANDOFF, `site at ${site} (${owner(site)}): a propagation upload is never handed to the Distro Sync sender`);
        assertResourceFirst(source.slice(site, next.at), `site at ${site} (${owner(site)})`);
    }
});

test("a Distro Sync over the MDU goes as a request Resource: _uploadForDistro hands the whole request to the link, which branches on the MDU itself", () => {
    // RFed version 3 (RFed.md §5.5): what the distro is owed goes as the
    // request /distro/sync, never as a packet the page builds. A request that
    // fits the link MDU is one REQUEST packet, and anything larger the same
    // bytes as a Resource flagged as a request (RNS/Link.py request()), so a
    // long sent-copy leaves the browser as a long DM's propagated copy does.
    const upload = method("_uploadForDistro(link, syncData, entry)");
    for (const needle of [...PACKET_PATHS, "new Packet(", "newLinkPacket(", "_transmit(", "sendResource(", "_sendWithProgress("]) {
        assert.equal(upload.indexOf(needle), -1, `_uploadForDistro builds or sends nothing itself (${needle})`);
    }
    assert.equal(upload.match(/\.sendRequestPacked\(/g)?.length, 1, "one request");
    assert.match(upload, /const data = Rfed\.distroSync\(syncData\);[\s\S]*requestId = link\.sendRequestPacked\(Rfed\.PATH\.DISTRO_SYNC, data, \{/,
        "the whole Distro Sync, packed as one bin, is the request's data");
    const send = method("_sendRequestPayload(requestPayload, options = {})", linkSource);
    assert.match(send, /if\(requestPayload\.length <= Link\.MDU\)\{\s*const packet = this\.newLinkPacket\(Packet\.REQUEST, requestPayload\);/,
        "the link sends a request that fits the MDU as one packet");
    assert.match(send, /return requestId;\s*\}\s*const requestId = Cryptography\.truncatedHash\(requestPayload\);[\s\S]*sending = Resource\.send\(this, requestPayload, \{ requestId, isRequest: true,/,
        "and anything larger as a request Resource, without falling through to the packet");
    assert.match(method("sendRequestPacked(path, packedData, options = {})", linkSource), /return this\._sendRequestPayload\(requestPayload, \{ \.\.\.options, path \}\);/);
});

test("what the distro is owed is handed to the Distro Sync sender from one place, _uploadOwed", () => {
    const handoffs = [];
    for (let i = source.indexOf(HANDOFF); i !== -1; i = source.indexOf(HANDOFF, i + 1)) handoffs.push(i);
    assert.deepEqual(handoffs.map(owner), ["_uploadOwed"]);
    assert.match(method("async _uploadOwed(link, entry, comingUp = null)"),
        /const syncData = await this\._buildDistroSync\(entry, distroKey\);[\s\S]*upload = this\._uploadForDistro\(link, syncData, entry\);/,
        "built as Distro Sync (the mark, the sealed message, the stamp), then sent");
});
