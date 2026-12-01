/**
 * A CHANNEL POST'S BUBBLE FOLLOWS ITS STATUS, IN THE REAL PAGE.
 *
 * 2026-10-01, James after the retichat.com deploy: "Channels don't seem to
 * update their chat send indicator when a message successfully hits the
 * rfed node." On the private staging chain (Retichat-js f56346c) a post
 * through the composer was proved by rfed at +1596 ms and echoed at
 * +1597 ms, its record went "sent" at +1604 ms, and its bubble still showed
 * the "sending" dot 25 s later (the same for a second post: record "sent"
 * at +551 ms). The status reached the store, never the screen. The post is
 * now the /channel/publish request on rfed.link, decided by rfed's answer
 * or its echo of the post (lib/channel_publish.js).
 *
 * This loads the real page (index.html, app.js, the nodes' policy) in
 * Chromium on a stand-in exchange, opens a channel and posts through the
 * composer, as a user does. rfed is played at the page's own seams: rfed.link
 * is a stand-in that keeps each request and lets the test answer it, and
 * rfed's echo goes through _handleChannelPacket, the handler every route of
 * rfed's fan-out ends in. The bubble is read from the DOM:
 *   - rfed's answer: the bubble says "sent" as it is handled (on f56346c
 *     it stays "sending");
 *   - rfed's echo before its answer, as rfed sends them: "sent" at the echo;
 *   - rfed's refusal: "failed" at once;
 *   - an exchange that lost the publish (its request fails `lost`): "failed"
 *     at once, and rfed's echo after that makes it "sent" (rfed had it
 *     after all);
 *   - a post a stopped session left "sending" with no mark of whether it
 *     went (an earlier version's): unconfirmed at the connect, with its note
 *     and Send again (LXMF_BEHAVIOUR.md §11.1);
 *   - a record whose status changed with no event of its own: the next
 *     message event brings its bubble in line, the note and Send again gone
 *     with "unconfirmed".
 * channel_send_status.test.mjs runs the same code under Node over a real
 * link. The stand-in rfed.link is lib/reticulum's Link as the page uses it:
 * request() gives a pending request with its `response` and its
 * "delivered" event.
 *
 * The page runs with no shared worker, so that the tab runs the session
 * itself (LXMF_BEHAVIOUR.md §11.1: a browser without shared workers does,
 * a supported mode): rfed is played at the session's seams, which are the
 * page's own only where the session runs in the page. Where it runs in the
 * site's shared worker, the tab is a window onto it, and nothing here could
 * reach the worker's RnsClient. What is tested is the page's drawing of a
 * post's status, which is the same in both.
 *
 * It runs only with RETICHAT_BOOT_TESTS=1 (`npm run test:full`; deploy.sh
 * always sets it), as the other Chromium tests do.
 *
 * Run: RETICHAT_BOOT_TESTS=1 node --test channel_send_status_page.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { channelHash } from "./lib/rfed_channel.js";
import { decode } from "./lib/reticulum/msgpack.js";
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

const CH = "public.indicator";

chromiumTest("the real page: a channel post's bubble says sent at rfed's answer or echo, failed at its refusal or a lost exchange, and follows its record on every message event", async (t) => {
    const browser = await launchChromium(t);
    if (!browser) return;
    const served = await servePageAndExchange();
    const { origin } = served;
    const CHANNEL_HASH = (await channelHash(CH)).toString("hex");
    try {
        const context = await browser.newContext({ serviceWorkers: "block" });
        const elsewhere = [];
        await context.route("**/*", (route) => {
            const u = new URL(route.request().url());
            if (u.origin === origin || (u.protocol === "https:" && u.hostname === "esm.sh")) return route.continue();
            elsewhere.push(route.request().url());
            return route.abort("blockedbyclient");
        });
        // No shared worker: the tab runs the session itself (see above).
        await context.addInitScript(() => { delete globalThis.SharedWorker; });
        await context.addInitScript((seed) => {
            if (sessionStorage.getItem("seeded")) return;
            for (const [k, v] of Object.entries(seed)) localStorage.setItem(`retichat_${k}`, JSON.stringify(v));
            sessionStorage.setItem("seeded", "1");
        }, {
            identity_private_key: "11".repeat(64),
            channels_v1: [{ channelName: CH, channelHash: CHANNEL_HASH, rfedNodeHash: "aa".repeat(16),
                isSubscribed: true, lastActivity: 3 }],
            [`cmsg_${CH}`]: [{ id: "seeded", dir: "out", content: "posted earlier", status: "sending", timestamp: Date.now() - 60_000 }],
        });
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

        // rfed, at the page's seams: subscribed, the stream bound, and an
        // rfed.link that keeps each request and lets the test answer it.
        await page.evaluate((ch) => {
            const c = window.RetichatTest.client;
            window.__published = [];
            window.__linksAsked = [];
            c._ensureChannelSubscribed = async () => null;
            c.openChannel = async () => {};
            c._rfedLinkAvailable = () => true;
            const link = {
                rtt: 0.1,
                // lib/reticulum's Link.request: a pending request at once,
                // its response a promise of `{ data }`, "delivered" once it is
                // handed on (here at once, as a packet would be).
                request(path, data, options) {
                    const entry = { path, packed: Array.from(data.bytes), watch: options?.watch, delivered: false };
                    const response = new Promise((resolve, reject) => { entry.resolve = resolve; entry.reject = reject; });
                    window.__published.push(entry);
                    return {
                        response,
                        once(name, fn) {
                            if (name !== "delivered") return;
                            entry.delivered = true;
                            queueMicrotask(fn);
                        },
                    };
                },
            };
            c._ensureRfedLink = async () => {
                window.__linksAsked.push("link");
                return link;
            };
            window.RetichatTest.app.openChat(ch);
        }, CH);
        const statusOf = (text) => page.evaluate((txt) => {
            const row = [...document.querySelectorAll(".msg-row[data-msg-id]")].find((r) => r.textContent.includes(txt));
            return row ? (row.querySelector(".msg-status")?.getAttribute("data-msg-status") ?? "(none)") : "(no bubble)";
        }, text);
        /** What an unconfirmed post's bubble says (App._buildUnconfirmed): its note and its button, or null. */
        const unconfirmedOf = (text) => page.evaluate((txt) => {
            const row = [...document.querySelectorAll(".msg-row[data-msg-id]")].find((r) => r.textContent.includes(txt));
            const box = row?.querySelector(".msg-unconfirmed");
            return box ? { note: box.querySelector(".msg-attach-note")?.textContent ?? null, button: box.querySelector("button.msg-send-again")?.textContent ?? null } : null;
        }, text);
        const post = async (text) => {
            const n = await page.evaluate(() => window.__published.length);
            await page.locator("#composer-input").fill(text);
            await page.locator("#composer-input").press("Enter");
            await within(page.waitForFunction((k) => window.__published.length > k, n, { timeout: 0 }), `"${text}" published`);
            return n;
        };
        /** The bubble of the post `text` says `status`: waited for in the page (it handles an answer
         *  on its own events), within 10 s of real time, a failure bound only. */
        const says = (text, status) => within(page.waitForFunction(([txt, want]) => {
            const row = [...document.querySelectorAll(".msg-row[data-msg-id]")].find((r) => r.textContent.includes(txt));
            return (row?.querySelector(".msg-status")?.getAttribute("data-msg-status") ?? null) === want;
        }, [text, status], { timeout: 0 }), `"${text}" says ${status}`);
        /** rfed answers publish `i` with `value`; then until the bubble of `text` says `status`. */
        const answer = async (i, value, text, status) => {
            await page.evaluate(([k, v]) => { window.__published[k].resolve({ data: v }); }, [i, value]);
            await says(text, status);
        };
        /** rfed's echo of publish `i`: its fan-out to this subscriber, as /channel/delivery carries
         *  it (RFed.md §4.3): the channel and the post of the publish `[channel, post, stamp]`
         *  (§4.2), the stamp left behind. */
        const echo = async (i) => {
            const packed = Uint8Array.from(await page.evaluate((k) => window.__published[k].packed, i));
            const [channel, post] = decode(packed);
            return page.evaluate((hex) => window.RetichatTest.client._handleChannelPacket(Buffer.from(hex, "hex")),
                Buffer.concat([Buffer.from(channel), Buffer.from(post)]).toString("hex"));
        };

        // 1. rfed answers: the bubble says sent as the answer is handled.
        const first = await post("first post");
        assert.deepEqual(await page.evaluate((k) => [window.__published[k].path, window.__published[k].delivered, window.__published[k].watch], first),
            ["/channel/publish", true, false], "the publish request on rfed.link, with no watch of the link's own (lib/channel_publish.js keeps it)");
        assert.deepEqual(await page.evaluate(() => window.__linksAsked), ["link"]);
        assert.equal(await statusOf("first post"), "sending");
        await answer(first, [true, null], "first post", "sent");
        assert.equal(await statusOf("first post"), "sent", "the bubble says sent as rfed's answer is handled");

        // 2. rfed's echo before its answer, as rfed sends them: sent at the echo.
        const second = await post("second post");
        assert.equal(await echo(second), true);
        assert.equal(await statusOf("second post"), "sent", "the bubble says sent as rfed's echo is handled");
        // The answer after the echo changes nothing: the page handles it on
        // microtasks alone (the answer is the stand-in's resolved promise),
        // and one turn of the page's event loop runs them all.
        await within(page.evaluate((k) => {
            window.__published[k].resolve({ data: [true, null] });
            return new Promise((resolve) => setTimeout(resolve, 0));
        }, second), `rfed's answer to publish ${second} handled`);
        assert.equal(await statusOf("second post"), "sent");

        // 3. rfed refuses: failed at once, saying why.
        const third = await post("third post");
        await answer(third, [false, "stamp_invalid"], "third post", "failed");
        assert.equal(await statusOf("third post"), "failed", "rfed's refusal fails the post at once");

        // 4. The exchange lost the publish: failed now; rfed's echo after it: sent.
        const fourth = await post("fourth post");
        await page.evaluate((k) => {
            window.__published[k].reject(Object.assign(new Error("the request's packet was lost: HTTP 502"), { code: "lost" }));
        }, fourth);
        await says("fourth post", "failed");
        assert.equal(await statusOf("fourth post"), "failed", "a lost publish fails the post at once");
        assert.equal(await echo(fourth), true);
        assert.equal(await statusOf("fourth post"), "sent", "rfed had it after all: the bubble follows");

        // 5. A record whose status changed without an event of its own: the
        // next message event (here a post received) brings its bubble in line.
        // The session's storage is no longer the page's localStorage
        // (LXMF_BEHAVIOUR.md §11.1): it is the one app.js gives lib/distro.js
        // (DistroManager.storage), written here behind the stores' back, as
        // the page's localStorage was. In a tab that runs the session nothing
        // hears its writes.
        // The seeded post was "sending" with no mark of whether it went (an
        // earlier version's): the connect decided it unconfirmed (§11.1,
        // _decideStoppedSends), its bubble saying so and offering Send again.
        assert.equal(await statusOf("posted earlier"), "unconfirmed");
        assert.deepEqual(await unconfirmedOf("posted earlier"), {
            note: "Not confirmed: the session stopped before the node confirmed it. It shows as sent when the node hands it back.",
            button: "Send again",
        });
        await page.evaluate(async (ch) => {
            const storage = (await import(new URL("lib/distro.js", location.href).href)).default.storage;
            const key = `retichat_cmsg_${ch}`;
            const records = JSON.parse(storage.getItem(key));
            records.find((m) => m.id === "seeded").status = "failed";
            storage.setItem(key, JSON.stringify(records));
        }, CH);
        assert.equal(await statusOf("posted earlier"), "unconfirmed", "(fixture) the write alone redraws nothing");
        await page.evaluate((ch) => window.RetichatTest.client._onMsg.forEach((fn) => fn({ kind: "channel-receive" }, ch)), CH);
        assert.equal(await statusOf("posted earlier"), "failed");
        assert.equal(await unconfirmedOf("posted earlier"), null, "no longer unconfirmed: its note and Send again gone");

        assert.deepEqual([dialogs, pageErrors, elsewhere], [[], [], []], "no complaint, no error, nothing left this machine but esm.sh");
        await context.close();
    } finally {
        await browser.close();
        served.close();
    }
});
