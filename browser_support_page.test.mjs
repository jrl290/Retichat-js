/**
 * A BROWSER THAT CANNOT RUN RETICHAT, OR A STORED KEY THAT DOES NOT OPEN: THE
 * PAGE SAYS SO AND CHANGES NOTHING STORED, IN THE REAL PAGE.
 *
 * James, 2026-11-30: a load failure never erases or replaces a stored key.
 * Retichat's identities and links need WebCrypto's Ed25519 and X25519. A
 * browser without them (older Safari, so every browser on an older iPhone or
 * iPad, and older Firefox and Chrome) gets lib/browser_check.js's plain page
 * in place of the app, and app.js stops at its first statement. A key stored
 * here that does not open, the identity's or the Distro's, gets a page of the
 * same kind (showNotOpened) before anything else reads or writes storage, and
 * the app stops there. Never the welcome screen, whose Create and Import
 * would write over the key.
 *
 * This loads the real page (index.html, lib/browser_check.js, app.js, the
 * nodes' policy) in Chromium, as the other page tests do. Where the browser
 * is to lack the curves, a script in front of every page script takes them
 * out of WebCrypto as such a browser lacks them: generateKey, importKey,
 * sign, verify, deriveBits and deriveKey refuse Ed25519 and X25519 with
 * NotSupportedError, and everything else is left alone.
 *   a. No curves, a profile stored (the identity's key, the Distro's, the
 *      delivery ratchets, the ratchets known for others, a contact and its
 *      messages): the too-old page with all three lines and the key button,
 *      which shows exactly the stored key and Settings' two warnings.
 *   b. No curves, nothing stored: the too-old page with the middle line
 *      alone, and no key button.
 *   c. The curves, the same profile with an identity key that is not a key:
 *      "Your identity couldn't be opened", and why, and no key button: only
 *      a key (128 hex characters) is offered to be shown.
 *   d. The curves, the same profile with a good identity key and a Distro key
 *      that is not one: "Your Distro identity couldn't be opened", and why,
 *      and the key button, which shows the stored identity key as in a.
 * In each: no welcome screen; every key and value stored as it was, byte for
 * byte, and no IndexedDB database made; nothing asked of the exchange (the
 * app goes no further); and nothing leaves this machine but esm.sh.
 *
 * It runs only with RETICHAT_BOOT_TESTS=1 (`npm run test:full`; deploy.sh
 * always sets it), as the other Chromium tests do.
 *
 * Run: RETICHAT_BOOT_TESTS=1 node --test browser_support_page.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Identity } from "./lib/reticulum/index.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf } from "./lib/hashes.js";

const htaccess = readFileSync(new URL("./.htaccess", import.meta.url), "utf8");
const POLICY = htaccess.match(/^\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s+"([^"]+)"\s*$/m)[1];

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

/**
 * The page from this directory, index.html with the nodes' policy, and a
 * config.json naming an exchange on this server. `asked` holds each request
 * for config.json or to the exchange, which a page that goes no further
 * never makes; the exchange answers nothing.
 */
async function servePage() {
    const ROOT = fileURLToPath(new URL(".", import.meta.url));
    const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".png": "image/png", ".json": "application/json" };
    const asked = [];
    const server = createServer(async (req, res) => {
        const path = new URL(req.url, "http://x").pathname;
        if (path === "/config.json") {
            asked.push(path);
            res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" })
                .end(JSON.stringify({ exchangeUrl: `http://127.0.0.1:${server.address().port}/exchange` }));
            return;
        }
        if (path.startsWith("/exchange/")) {
            asked.push(path);
            for await (const chunk of req) void chunk;
            res.writeHead(404).end();
            return;
        }
        const file = join(ROOT, path.endsWith("/") ? `${path}index.html` : path);
        try {
            const data = await readFile(file);
            res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "cache-control": "no-store",
                ...(file.endsWith("index.html") ? { "content-security-policy": POLICY } : {}) }).end(data);
        } catch {
            res.writeHead(404).end();
        }
    });
    await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
    return { origin: `http://127.0.0.1:${server.address().port}`, asked, close() { server.close(); } };
}

/** A failure bound for a test step: `promise`, or a failure naming `what`
 *  if it has not settled in 10 s. Never a way to pass. */
function within(promise, what) {
    let timer;
    const bound = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what}: not within 10 s`)), 10_000); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
}

/**
 * In front of every page script: WebCrypto as a browser without Ed25519 and
 * X25519 has it. The six methods that take an algorithm by name refuse
 * either curve, as such a browser does; everything else is left alone.
 */
function withoutCurves() {
    if (typeof SubtleCrypto === "undefined") return;
    const lacked = (algorithm) => /^(?:ed25519|x25519)$/i.test(typeof algorithm === "string" ? algorithm : String(algorithm?.name ?? ""));
    // Where each method takes the algorithm: importKey(format, keyData, algorithm, …), the others first.
    for (const [method, at] of [["generateKey", 0], ["importKey", 2], ["sign", 0], ["verify", 0], ["deriveBits", 0], ["deriveKey", 0]]) {
        const real = SubtleCrypto.prototype[method];
        SubtleCrypto.prototype[method] = function (...args) {
            return lacked(args[at])
                ? Promise.reject(new DOMException("The algorithm is not supported", "NotSupportedError"))
                : real.apply(this, args);
        };
    }
}

/** In front of every page script, on the first load only: `stored` written
 *  to localStorage, each value the very string given. */
function seed(stored) {
    if (sessionStorage.getItem("seeded")) return;
    for (const [key, value] of Object.entries(stored)) localStorage.setItem(key, value);
    sessionStorage.setItem("seeded", "1");
}

/** A private key as the page stores it (64 bytes, as hex), and its identity. */
async function newKey() {
    const hex = randomBytes(64).toString("hex");
    return { hex, identity: await Identity.fromPrivateKey(fromHex(hex)) };
}

/**
 * A profile stored as the page stores it: the identity's private key (a
 * JSON string of hex), the Distro's (the hex itself, not JSON), the
 * delivery address's ratchets (a JSON string of base64), the ratchets known
 * for others (an object, received now), and a contact with its messages.
 * `identity` and `distro` replace what is stored for either key.
 */
async function profile({ identity, distro } = {}) {
    const me = await newKey();
    const alice = await Identity.create();
    const own = addressHexOf(me.identity.publicKey, "lxmf.delivery");
    const contact = addressHexOf(alice.publicKey, "lxmf.delivery");
    const now = Date.now();
    return {
        hex: me.hex,
        stored: {
            retichat_identity_private_key: identity ?? JSON.stringify(me.hex),
            retichat_distro_identity: distro ?? (await newKey()).hex,
            [`retichat_ratchets_${own}`]: JSON.stringify(randomBytes(96).toString("base64")),
            retichat_ratchets_known_v1: JSON.stringify({ [contact]: [randomBytes(32).toString("hex"), Math.floor(now / 1000)] }),
            retichat_contacts_v2: JSON.stringify([{ destHash: contact, publicKey: toHex(alice.publicKey), hidden: false, allowlisted: true,
                localName: "Alice", messageName: null, messageNameAt: null, announceName: null, legacyName: null, isDistro: false }]),
            [`retichat_msg_${contact}`]: JSON.stringify([
                { id: "m1", dir: "in", content: "hello from Alice", status: "received", timestamp: now - 120_000 },
                { id: "m2", dir: "out", content: "hello Alice", status: "delivered", timestamp: now - 60_000 },
            ]),
        },
    };
}

/** What is stored for a key that is not one: 128 characters, but not hex. */
const NOT_A_KEY = "zz".repeat(64);

const TOO_OLD = "This browser is too old for Retichat";
const KEPT = "Your identity and messages stay on this device, untouched.";
const UPDATE = "Open this page in an up-to-date browser. On an iPhone or iPad every browser uses the same engine, so that means updating iOS.";
const MOVE = "If this device can't be updated, you can move your identity to another device: show your private key below, and import it there.";
const LACKS = "This browser's cryptography lacks Ed25519 and X25519, which Retichat needs.";
const NOT_OPENED = ["Retichat found it on this device but couldn't open it, so it changed nothing.", "Your identity and messages stay on this device."];
const WHY_NOT_A_KEY = "Why: what is stored is not a private key of 128 hex characters.";
const SHOW_KEY = "🔑 Show my private key";

/** Settings' two warnings over the private key it shows (App's Identity
 *  screen), which the page that says why shows over it too. */
const SETTINGS_WARNINGS = [...readFileSync(new URL("./app.js", import.meta.url), "utf8")
    .matchAll(/h\("div", \{ className: "secret-warning" \},\s*"([^"]+)"\)/g)].map((m) => m[1]);

/** The page in place of the app (lib/browser_check.js): its title, its
 *  lines, why, and its buttons. */
const shown = (page) => page.evaluate(() => {
    const card = document.querySelector("#app > .onboarding.cannot-open");
    return {
        title: card.querySelector("h1").textContent,
        lines: [...card.querySelectorAll("p.subtitle")].map((p) => p.textContent),
        why: [...card.querySelectorAll("p.cannot-open-why")].map((p) => p.textContent),
        buttons: [...card.querySelectorAll("button")].map((b) => b.textContent),
    };
});

/** Clicks the page's key button, and checks what it shows: exactly `hex`,
 *  the identity's key as stored, under Settings' two warnings, with a
 *  button that hides it again and one that copies it. */
async function showsKey(page, hex) {
    assert.equal(SETTINGS_WARNINGS.length, 2, "Settings' two warnings, read from app.js");
    await page.locator("#app > .cannot-open button", { hasText: SHOW_KEY }).click();
    await within(page.locator("#app > .cannot-open .secret-value").waitFor({ timeout: 0 }), "the key shown");
    assert.deepEqual(await page.evaluate(() => {
        const card = document.querySelector("#app > .cannot-open");
        return {
            warnings: [...card.querySelectorAll(".secret-warning")].map((e) => e.textContent),
            key: [...card.querySelectorAll(".secret-value")].map((e) => e.textContent),
            buttons: [...card.querySelectorAll("button")].map((b) => b.textContent),
        };
    }), { warnings: SETTINGS_WARNINGS, key: [hex], buttons: ["🙈 Hide private key", "⧉ Copy private key"] },
    "the stored key exactly, under Settings' two warnings, with a button that copies it");
}

/** Whatever of the welcome screen (App._renderOnboarding) is on the page. */
const welcome = (page) => page.evaluate(() => ({
    onboarding: [...document.querySelectorAll(".onboarding")].map((e) => e.className),
    importField: document.querySelector("#import-hex") !== null,
    createOrImport: [...document.querySelectorAll("button")].map((b) => b.textContent).filter((t) => /Create New Identity|Import Identity/.test(t)),
}));

/** Every key and value in localStorage, and the IndexedDB databases there are. */
const storage = (page) => page.evaluate(async () => ({
    stored: Object.fromEntries(Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i)).map((k) => [k, localStorage.getItem(k)])),
    databases: (await indexedDB.databases()).map((d) => d.name),
}));

/**
 * Loads the real page over `stored`, without Ed25519 and X25519 unless
 * `curves`, and once it shows the page that says why it cannot open, runs
 * `check(page)`; then the rest that holds in every case: no welcome screen,
 * storage byte for byte as it was and no IndexedDB database, nothing asked
 * of the exchange, no dialog or error, nothing sent anywhere but esm.sh.
 */
async function onPage(t, { stored, curves }, check) {
    const browser = await launchChromium(t);
    if (!browser) return;
    const served = await servePage();
    try {
        const context = await browser.newContext({ serviceWorkers: "block" });
        const elsewhere = [];
        await context.route("**/*", (route) => {
            const u = new URL(route.request().url());
            if (u.origin === served.origin || (u.protocol === "https:" && u.hostname === "esm.sh")) return route.continue();
            elsewhere.push(route.request().url());
            return route.abort("blockedbyclient");
        });
        if (!curves) await context.addInitScript(withoutCurves);
        await context.addInitScript(seed, stored);
        const page = await context.newPage();
        const pageErrors = [], dialogs = [];
        page.on("pageerror", (e) => pageErrors.push(e.message));
        page.on("dialog", (d) => { dialogs.push(d.message()); d.dismiss().catch(() => {}); });

        await page.goto(`${served.origin}/index.html`);
        await within(page.waitForFunction(() => document.querySelector("#app > .onboarding.cannot-open > h1"), null, { timeout: 0 }),
            "the page that says why Retichat cannot open");
        await check(page);

        assert.deepEqual(await welcome(page), { onboarding: ["onboarding cannot-open"], importField: false, createOrImport: [] },
            "never the welcome screen, whose Create and Import would write over the key");
        assert.deepEqual(await storage(page), { stored, databases: [] },
            "every key and value stored as it was, byte for byte, and no IndexedDB database made");
        assert.deepEqual([served.asked, dialogs, pageErrors, elsewhere], [[], [], [], []],
            "nothing asked of the exchange, no dialog, no error, nothing left this machine but esm.sh");
        await context.close();
    } finally {
        await browser.close();
        served.close();
    }
}

chromiumTest("a browser without Ed25519 and X25519, a profile stored: the too-old page says the identity and messages stay, and how to move the identity; its key button shows exactly the stored key with Settings' warnings; nothing stored changes", async (t) => {
    const { hex, stored } = await profile();
    await onPage(t, { stored, curves: false }, async (page) => {
        assert.deepEqual(await shown(page), { title: TOO_OLD, lines: [KEPT, UPDATE, MOVE], why: [LACKS], buttons: [SHOW_KEY] });
        await showsKey(page, hex);
    });
});

chromiumTest("a browser without Ed25519 and X25519, nothing stored: the too-old page says only how to update, with no key button; storage stays empty", async (t) => {
    await onPage(t, { stored: {}, curves: false }, async (page) => {
        assert.deepEqual(await shown(page), { title: TOO_OLD, lines: [UPDATE], why: [LACKS], buttons: [] });
    });
});

chromiumTest("an identity key stored that is not a key: the page says it couldn't be opened and why, offers no key to show, and nothing stored changes", async (t) => {
    const { stored } = await profile({ identity: JSON.stringify(NOT_A_KEY) });
    await onPage(t, { stored, curves: true }, async (page) => {
        assert.deepEqual(await shown(page), { title: "Your identity couldn't be opened", lines: NOT_OPENED, why: [WHY_NOT_A_KEY], buttons: [] },
            "no key button: what is stored is not a key");
    });
});

chromiumTest("a good identity key and a Distro key stored that is not one: the page says the Distro identity couldn't be opened and why; its key button shows exactly the stored identity key with Settings' warnings; both keys, and all else stored, stay as they were", async (t) => {
    const { hex, stored } = await profile({ distro: NOT_A_KEY });
    await onPage(t, { stored, curves: true }, async (page) => {
        assert.deepEqual(await shown(page), { title: "Your Distro identity couldn't be opened", lines: NOT_OPENED, why: [WHY_NOT_A_KEY], buttons: [SHOW_KEY] });
        await showsKey(page, hex);
        const keys = await page.evaluate(() => [localStorage.getItem("retichat_identity_private_key"), localStorage.getItem("retichat_distro_identity")]);
        assert.deepEqual(keys, [stored.retichat_identity_private_key, NOT_A_KEY], "both keys byte for byte");
    });
});
