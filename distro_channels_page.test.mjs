/**
 * CHANNELS AND THE DISTRO, IN THE REAL PAGE — RFed-rust SPEC.md §17.12,
 * RFed-spec/Channel.md "Distro holders" (James, 2026-10-03).
 *
 * The page (index.html, app.js, the nodes' policy) in Chromium on a
 * stand-in exchange, holding a distro D and two channels, one of them open:
 *   - a post the user made as D on another device is the user's own bubble,
 *     "sent", with no sender label (on 24d83e6 a stranger's bubble, labelled
 *     with the device's hash);
 *   - a join made on another device puts the channel in the chat list, and
 *     a leave made there takes the open channel away and closes its chat;
 *   - the Leave button sends the user's leave to the distro as one
 *     membership message, and a post made here is signed as D;
 *   - a leave owed while the propagation link is down is dropped, saying
 *     so, when the user forgets D with the Forget button, and is not sent
 *     when D is imported again and the link comes up; a §17.11 sent-copy
 *     owed then is not dropped, and goes to D, the same bytes (James,
 *     2026-10-03).
 * rfed is played at the page's own seams: rfed.link is a stand-in for
 * lib/reticulum's Link as the page uses it (request() gives a pending
 * request with its `response` and its "delivered" event) that keeps what
 * the page sends, and rfed's fan-out goes through _handleChannelPacket and
 * _handleDistroBlob, the handlers every route of it ends in.
 * distro_channels.test.mjs runs the same code under Node.
 *
 * The page runs with no shared worker, so that the tab runs the session
 * itself (LXMF_BEHAVIOUR.md §11.1: a browser without shared workers does,
 * a supported mode): rfed is played at the session's seams, and the
 * session's handlers and outbox are driven and read through
 * window.RetichatTest, which are the page's own only where the session
 * runs in the page. Where it runs in the site's shared worker, the tab is a
 * window onto it, and nothing here could reach the worker's RnsClient.
 *
 * It runs only with RETICHAT_BOOT_TESTS=1 (`npm run test:full`; deploy.sh
 * always sets it), as the other Chromium tests do.
 *
 * Run: RETICHAT_BOOT_TESTS=1 node --test distro_channels_page.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Buffer } from "node:buffer";
import { Identity } from "./lib/reticulum/index.js";
import { decode } from "./lib/reticulum/msgpack.js";
import { concat, fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf } from "./lib/hashes.js";
import { packMessage } from "./lib/lxmf/index.js";
import { channelHash, channelLxmPack, channelLxmUnpack } from "./lib/rfed_channel.js";
import { SYNC_MARK } from "./lib/rfed.js";
import { ABSENT } from "./lib/display_name.js";
import { channelSyncFields, readChannelSync } from "./lib/channel_sync.js";
import { failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const htaccess = readFileSync(new URL("./.htaccess", import.meta.url), "utf8");
const POLICY = htaccess.match(/^\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s+"([^"]+)"\s*$/m)[1];
/** The files .htaccess sets it on (the <FilesMatch> around it): the page and the session's worker script. */
const POLICY_FILES = new RegExp(htaccess.match(/<FilesMatch "([^"]+)">\s*\n\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s/)[1]);

const BOOT_TESTS = process.env.RETICHAT_BOOT_TESTS === "1";
const chromiumTest = BOOT_TESTS ? test
    : (name, fn) => test(name, { skip: "RETICHAT_BOOT_TESTS is not 1: run `npm run test:full` (deploy.sh always does)" }, fn);

/** Playwright's Chromium, or null when the test was skipped for want of it. */
async function launchChromium(t) {
    let chromium;
    try {
        ({ chromium } = createRequire(new URL("../test-harnesses/distro-pipeline/package.json", import.meta.url))("playwright"));
    } catch {
        t.skip("no Playwright in ../test-harnesses/distro-pipeline");
        return null;
    }
    try {
        return await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage"] });
    } catch (e) {
        if (/Executable doesn't exist/i.test(e?.message ?? "")) { t.skip("Playwright has no Chromium installed"); return null; }
        throw e;
    }
}

/** The page from this directory, index.html with the nodes' policy, and a
 *  config.json naming an exchange on this server that registers the page
 *  and answers each exchange with nothing to deliver. */
async function servePageAndExchange() {
    const ROOT = fileURLToPath(new URL(".", import.meta.url));
    const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".png": "image/png", ".json": "application/json" };
    const json = (res, body) => res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(body));
    const server = createServer(async (req, res) => {
        const path = new URL(req.url, "http://x").pathname;
        if (path === "/config.json") { json(res, { exchangeUrl: `http://127.0.0.1:${server.address().port}/exchange` }); return; }
        if (path.startsWith("/exchange/")) {
            for await (const chunk of req) void chunk;
            // A PHP node without Stage 1 (signed registration) answers the
            // challenge 404, the one answer on which the page registers
            // unsigned (post_interface.js); any other answer stops it.
            if (path === "/exchange/v1/interfaces/challenge") {
                res.writeHead(404).end();
                return;
            }
            if (path === "/exchange/v1/interfaces/register") {
                json(res, { interface_id: "f".repeat(32), session_token: "e".repeat(64), max_batch_packets: 64, max_packet_bytes: 500, idle_exchange_interval_ms: 100 });
                return;
            }
            if (path === "/exchange/v1/interfaces/exchange") {
                json(res, { delivery_packets: [], delivery_batch_id: null, idle_exchange_interval_ms: 100 });
                return;
            }
            res.writeHead(200).end();
            return;
        }
        const file = join(ROOT, path.endsWith("/") ? `${path}index.html` : path);
        try {
            const data = await readFile(file);
            res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "cache-control": "no-store",
                ...(POLICY_FILES.test(basename(file)) ? { "content-security-policy": POLICY } : {}) }).end(data);
        } catch {
            res.writeHead(404).end();
        }
    });
    await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
    return { origin: `http://127.0.0.1:${server.address().port}`, close() { server.close(); } };
}

/** A failure bound for a test step: `promise`, or a failure naming `what`
 *  if it has not settled in 10 s. Never a way to pass. */
function within(promise, what) {
    let timer;
    const bound = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what}: not within 10 s`)), 10_000); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
}

const lxmfHash = (identity) => addressHexOf(identity.publicKey, "lxmf.delivery");
const OPEN = "public.open-here";
const OTHER = "public.also-here";
const ELSEWHERE = "public.joined-elsewhere";
const SIBLING = "5b".repeat(16);   // another device of the distro

/** A membership message from the sibling, as RFed fans it out: D | D-encrypted. */
async function siblingC(distro, op, name, atMs) {
    const D = fromHex(lxmfHash(distro));
    const { packed } = await packMessage({ source: distro, destinationHash: D, sourceHash: D, timestamp: atMs / 1000,
        content: "", fields: channelSyncFields(op, name, atMs, SIBLING) });
    return toHex(concat(packed.subarray(0, 16), await distro.encrypt(packed.subarray(16))));
}

/** The message a /distro/sync the page sent carries (RFed.md §5.5): its data is one bin, the mark,
 *  the sealed message (D, then the rest encrypted to D) and a stamp of 32 bytes; opened with the
 *  Distro's key, as LXMF packed it. */
async function syncedMessage(distro, packedHex) {
    const data = Buffer.from(decode(fromHex(packedHex)));
    const sealed = data.subarray(SYNC_MARK.length, data.length - 32);
    const opened = await distro.decrypt(sealed.subarray(16));
    assert.ok(opened, "it opens with the Distro's key");
    return Buffer.concat([sealed.subarray(0, 16), opened.plaintext]);
}

chromiumTest("the real page: a sibling's post is the user's own bubble; a sibling's join and leave change the list and close the open chat; Leave and a post go out as the distro; the membership message owed to a forgotten distro is dropped, and its sent-copy still goes to it", async (t) => {
    const browser = await launchChromium(t);
    if (!browser) return;
    const served = await servePageAndExchange();
    const { origin } = served;
    const distro = await Identity.create();
    const D = lxmfHash(distro);
    const distroHex = toHex(distro.privateKey);
    const hashOf = Object.fromEntries(await Promise.all([OPEN, OTHER].map(async (name) => [name, (await channelHash(name)).toString("hex")])));
    try {
        const context = await browser.newContext({ serviceWorkers: "block" });
        const elsewhere = [];
        await context.route("**/*", (route) => {
            const u = new URL(route.request().url());
            if (u.origin === origin || (u.protocol === "https:" && u.hostname === "esm.sh")) return route.continue();
            elsewhere.push(route.request().url());
            return route.abort("blockedbyclient");
        });
        const channel = (name, lastActivity) => ({ channelName: name, channelHash: hashOf[name],
            rfedNodeHash: "aa".repeat(16), isSubscribed: true, lastActivity });
        // No shared worker: the tab runs the session itself (see above).
        await context.addInitScript(() => { delete globalThis.SharedWorker; });
        await context.addInitScript(([seed, distroKey]) => {
            if (sessionStorage.getItem("seeded")) return;
            for (const [k, v] of Object.entries(seed)) localStorage.setItem(`retichat_${k}`, JSON.stringify(v));
            localStorage.setItem("retichat_distro_identity", distroKey);
            sessionStorage.setItem("seeded", "1");
        }, [{
            identity_private_key: "22".repeat(64),
            channels_v1: [channel(OPEN, 3), channel(OTHER, 2)],
        }, distroHex]);
        const page = await context.newPage();
        const pageErrors = [], dialogs = [];
        page.on("pageerror", (e) => pageErrors.push(e.message));
        page.on("dialog", (d) => { dialogs.push(d.message()); d.accept().catch(() => {}); });

        const lines = [];
        page.on("console", (m) => lines.push(m.text()));
        await page.goto(`${origin}/index.html`);
        await within(page.waitForFunction(() => window.RetichatTest?.state().status === "online", null, { timeout: 0 }), "the page online on its exchange");
        assert.equal(await page.evaluate(() => typeof globalThis.SharedWorker), "undefined");
        assert.ok(!lines.some((line) => line.includes("a window onto the session")), "(fixture) the tab runs the session itself");
        assert.equal(await page.evaluate(() => window.RetichatTest.distro().lxmfDeliveryHash), D, "(fixture) the page holds the distro");
        assert.equal(await page.evaluate(() => window.RetichatTest.channelPoster()), D, "it posts as the distro");

        // rfed, at the page's seams.
        await page.evaluate(() => {
            const c = window.RetichatTest.client;
            window.__published = [];
            window.__uploads = [];
            window.__requests = [];
            c._ensureChannelSubscribed = async () => null;
            c.openChannel = async () => {};
            c._rfedRequest = async (path) => { window.__requests.push(path); return [true]; };
            c._rfedLinkAvailable = () => true;
            // rfed.link, up: every request answered [true], which for /distro/sync
            // is its proof (RFed.md §5.5); a Distro Sync is that request. As
            // lib/reticulum's Link: request() gives a pending request, its
            // response `{ data }`, "delivered" once handed on as a packet.
            const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
            const link = {
                rtt: 0.1,
                state: "active",
                request(path, data) {
                    const packed = data.bytes;
                    window.__published.push({ path, packed: toHex(packed) });
                    if (path === "/distro/sync") window.__uploads.push(toHex(packed));
                    return {
                        sentAs: "packet",
                        response: Promise.resolve({ data: [true] }),
                        once(name, fn) { if (name === "delivered") queueMicrotask(fn); },
                    };
                },
            };
            window.__link = link;
            c._ensureRfedLink = async () => link;
            c._rfedCarrier = () => (window.__linkDown ? null : link);
            // LXMF's terms at the node, and the stamp at their cost (none here).
            c._rfedLxmfTerms = { node: c._rfedNodeInUse(), cost: 0, flexibility: 0 };
            c._computePropagationStamp = async () => Buffer.alloc(32);
        });
        /** The channels the chat list shows. */
        const sidebar = () => page.evaluate(() => [...document.querySelectorAll(".sidebar *")]
            .map((e) => (e.childNodes.length === 1 && e.firstChild.nodeType === 3 ? e.textContent : ""))
            .filter((s) => s.startsWith("#public.")).sort());
        assert.deepEqual(await sidebar(), [`#${OTHER}`, `#${OPEN}`]);
        await page.evaluate((ch) => window.RetichatTest.app.openChat(ch), OPEN);
        await within(page.locator("#composer-input").waitFor({ state: "attached", timeout: 0 }), "the open channel's composer");

        // 1. The user's post from the phone, as D, through rfed's fan-out.
        const fromPhone = await channelLxmPack(OPEN, distro, "posted on my phone", ABSENT, Date.now() - 2000);
        assert.equal(await page.evaluate((hex) => window.RetichatTest.client._handleChannelPacket(Buffer.from(hex, "hex")), fromPhone.wire.toString("hex")), true);
        const bubble = await page.evaluate((txt) => {
            const row = [...document.querySelectorAll(".msg-row[data-msg-id]")].find((r) => r.textContent.includes(txt));
            return row ? { own: row.classList.contains("own"), their: row.classList.contains("their"), label: !!row.querySelector(".msg-sender"),
                status: row.querySelector(".msg-status")?.getAttribute("data-msg-status") ?? null } : null;
        }, "posted on my phone");
        assert.deepEqual(bubble, { own: true, their: false, label: false, status: "sent" }, "the user's own bubble, sent, under no label");

        // 2. A post made here goes out as D.
        await page.locator("#composer-input").fill("posted on the laptop");
        await page.locator("#composer-input").press("Enter");
        await within(page.waitForFunction(() => window.__published.length === 1, null, { timeout: 0 }), "the post published");
        const published = fromHex(await page.evaluate(() => window.__published[0].packed));
        // /channel/publish is [channel, post, stamp] (RFed.md §4.2); the post on the wire is channel | post.
        const [publishedChannel, publishedPost] = decode(published);
        assert.equal(toHex((await channelLxmUnpack(OPEN, concat(publishedChannel, publishedPost))).sourceHash), D,
            "signed as the distro");

        // 3. A join made on the phone: the channel is listed here.
        assert.equal(await page.evaluate((hex) => window.RetichatTest.client._handleDistroBlob(null, Buffer.from(hex, "hex")),
            await siblingC(distro, "join", ELSEWHERE, Date.now())), true);
        assert.deepEqual(await sidebar(), [`#${OTHER}`, `#${ELSEWHERE}`, `#${OPEN}`].sort());
        assert.equal(await page.evaluate(() => window.RetichatTest.app.state.activeHash), OPEN, "the open chat stays open");

        // 4. A leave of the open channel made on the phone: gone, and its chat closed.
        assert.equal(await page.evaluate((hex) => window.RetichatTest.client._handleDistroBlob(null, Buffer.from(hex, "hex")),
            await siblingC(distro, "leave", OPEN, Date.now() + 1)), true);
        await within(page.waitForFunction(() => !document.querySelector("#composer-input"), null, { timeout: 0 }), "the open chat closed");
        assert.equal(await page.evaluate(() => window.RetichatTest.app.state.activeHash), null);
        assert.deepEqual(await sidebar(), [`#${OTHER}`, `#${ELSEWHERE}`].sort());
        assert.ok((await page.evaluate(() => window.__requests)).includes("/channel/unsubscribe"), "unsubscribed here (RFed.md §4.1), with this device's key");
        assert.deepEqual(await page.evaluate(() => window.__uploads.length), 0, "applying the phone's changes sent nothing back");

        // 5. The Leave button: the user's own leave, sent to the distro.
        await page.evaluate((ch) => { const app = window.RetichatTest.app; app.openChat(ch); app.state.showChannelInfo = true; app.state.channelInfoName = ch; app.render(); }, OTHER);
        await page.getByText("Leave Channel").click();
        await within(page.waitForFunction(() => window.__uploads.length === 1, null, { timeout: 0 }), "the leave sent to the distro");
        const upload = await syncedMessage(distro, await page.evaluate(() => window.__uploads[0]));
        assert.equal(upload.subarray(0, 16).toString("hex"), D, "to the distro");
        assert.deepEqual(readChannelSync(upload.subarray(96))?.sync?.op, "leave");
        assert.equal(readChannelSync(upload.subarray(96)).sync.name, OTHER);
        assert.deepEqual(await sidebar(), [`#${ELSEWHERE}`]);
        // Said sent once the node's [true] proved it (_uploadForDistro).
        await within(page.waitForFunction(() => window.Harness.events.some((e) => e.kind === "distro-channel-sync-sent"), null, { timeout: 0 }),
            "the leave proved by the node");
        assert.deepEqual(await page.evaluate(() => window.Harness.events.filter((e) => e.kind === "distro-channel-sync-sent").map((e) => [e.detail.op, e.detail.how])),
            [["leave", "packet"]]);
        assert.deepEqual(await page.evaluate(() => window.RetichatTest.distroOwed()), [], "proved: owed no more");

        // 6. RFed SPEC §17.12: the membership message owed to D when the
        //    user forgets D is dropped then, saying so, and never sent if D
        //    comes back (DistroManager.onChange). Review of a448e98: it was
        //    kept, and went when D was imported again. A sent-copy owed to D
        //    then is still owed, and goes to D (James, 2026-10-03; until then
        //    it was dropped too).
        const warnings = [];
        page.on("console", (m) => { if (m.type() === "warning") warnings.push(m.text()); });
        await page.evaluate(() => { window.__linkDown = true; });
        await page.evaluate((ch) => window.RetichatTest.client.leaveChannel(ch), ELSEWHERE);
        const TO = "0123456789abcdef0123456789abcdef";
        await page.evaluate((to) => window.RetichatTest.client._sendDistroSentCopy(to, "", "sent before D was forgotten"), TO);
        assert.deepEqual(await page.evaluate(() => window.RetichatTest.distroOwed().map((e) => [e.kind, e.op ?? e.to, e.name ?? null])),
            [["channel", "leave", ELSEWHERE], ["sent", TO, null]], "owed while rfed.link is down");
        await page.evaluate(() => window.RetichatTest.app._forgetDistro());     // the Forget button, confirmed
        assert.equal(await page.evaluate(() => window.RetichatTest.distro().has), false);
        assert.deepEqual(await page.evaluate(() => window.RetichatTest.distroOwed().map((e) => [e.kind, e.to, e.distro])), [["sent", TO, D]],
            "the leave dropped when D was forgotten; the sent-copy still owed to D");
        assert.ok(warnings.some((line) => line.includes(`the leave of #${ELSEWHERE} (§17.12) was owed to ${D.slice(0, 8)}, a distro this device no longer holds — dropped: this device sends it no more (§17.12)`)),
            warnings.join("\n"));
        assert.equal(warnings.filter((line) => line.includes("a distro this device no longer holds")).length, 1, "nothing said of the sent-copy");
        await page.evaluate((hex) => { window.RetichatTest.adoptDistro(hex).catch(() => {}); }, distroHex);
        assert.equal(await page.evaluate(() => window.RetichatTest.distro().lxmfDeliveryHash), D, "D imported again");
        await page.evaluate(async () => { window.__linkDown = false; await window.RetichatTest.client._sendDistroOutbox(window.__link, "hello"); });
        assert.equal(await page.evaluate(() => window.__uploads.length), 2, "step 5's leave, then the sent-copy; never the dropped leave");
        const copy = await syncedMessage(distro, await page.evaluate(() => window.__uploads[1]));
        assert.equal(copy.subarray(0, 16).toString("hex"), D, "to D");
        assert.equal(readChannelSync(copy.subarray(96)), null, "not a membership message");
        await within(page.waitForFunction(() => window.RetichatTest.distroOwed().length === 0, null, { timeout: 0 }), "the sent-copy proved");

        assert.deepEqual([dialogs.map((d) => d.split("?")[0]), pageErrors, elsewhere],
            [[`Leave #${OTHER}`, "Forget the current distro identity"], [], []], "the two confirmations only; no error; nothing left this machine but esm.sh");
        await context.close();
    } finally {
        await browser.close();
        served.close();
    }
});
