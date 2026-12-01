/**
 * A BROWSER THAT LACKS SOMETHING RETICHAT NEEDS, OR A STORED KEY THAT DOES NOT
 * OPEN: WHAT THE REAL PAGE DOES, AND THAT IT CHANGES NOTHING STORED
 * (LXMF_BEHAVIOUR.md §11.2).
 *
 * James, 2026-11-30: a load failure never erases or replaces a stored key.
 * Retichat's identities and links need X25519 and Ed25519. Where the
 * browser's WebCrypto lacks them (older Safari, so every browser on an older
 * iPhone or iPad, and older Firefox and Chrome), lib/browser_check.js has
 * lib/reticulum take them from the small library served with the page
 * (@noble/curves, lib/reticulum/vendor/), in the page and in the session's
 * shared worker alike, and the app runs on it. Only where that library cannot
 * be loaded does a plain page say so, reading and writing nothing. A browser
 * that cannot run the web client at all, one without JavaScript modules or
 * one that cannot read the app's code, gets lib/too_old.js's page in the
 * app's place, whose "Show my private key" reads the key only when pressed,
 * the session's storage first, then localStorage, and writes nothing. A key
 * stored here that does not open, the identity's or the Distro's, gets a page
 * of the same kind (showNotOpened) before anything else reads or writes
 * storage, and the app stops there. Never the welcome screen over a stored
 * key, whose Create and Import would write over it.
 *
 * This loads the real page (index.html, lib/too_old.js, lib/browser_check.js,
 * app.js and the session's shared worker, the nodes' policy) in Chromium, as
 * the other page tests do. Where the browser is to lack the curves, WebCrypto
 * refuses them as such a browser does (withoutCurves): in the page, by a
 * script in front of every page script, and in the session's shared worker,
 * by a module this test's server puts in front of lib/session_worker.js's own
 * imports, which a worker evaluates first.
 *   a. No curves, a profile stored (the identity's key, the Distro's, the
 *      delivery ratchets, the ratchets known for others, a contact and its
 *      messages): the app opens with that identity, sending as that Distro,
 *      and its contact, on the library, which the page and the worker each
 *      fetch from lib/reticulum/vendor/ on this site. Not the too-old page.
 *   b. No curves, nothing stored: the welcome screen, and Create makes an
 *      identity on the library, whose stored key opens to it outside the
 *      browser; the worker's session opens it on the library too.
 *   c. No curves and no library to be had (its first module answers 404), a
 *      profile stored: "Retichat couldn't load a part it needs", and why, and
 *      no key button; nothing reads storage.
 *   d. app.js that does not parse (a browser that cannot read the app's
 *      code), a profile stored: lib/too_old.js's page, its three lines and
 *      why; nothing reads storage until its key button is pressed, which
 *      shows exactly the stored key with Settings' two warnings.
 *   e. The same, nothing stored: pressing the button says no key is stored.
 *   f. The same, the session's storage (after the move) holding a newer key
 *      than localStorage's: the button shows the session's.
 *   g. No JavaScript modules: lib/too_old.js's page says so, and its button
 *      shows the stored key.
 *   h. The curves, the profile with an identity key that is not a key: "Your
 *      identity couldn't be opened", and why, and no key button: only a key
 *      (128 hex characters) is offered to be shown.
 *   i. The curves, the profile with a good identity key and a Distro key that
 *      is not one: "Your Distro identity couldn't be opened", and why, and the
 *      key button, which shows the stored identity key as in d.
 *   j. As i, the profile moved into the session's storage and an older one
 *      left in localStorage: the key button shows the session's identity key.
 * Wherever the page stops (c to j): no welcome screen; every key and value
 * stored as it was, byte for byte, in localStorage and in the session's
 * storage, no IndexedDB database made, and no call that writes localStorage
 * or deletes a database; nothing asked of the exchange and no session
 * worker (the app goes no further). In every case: no dialog, no error but
 * app.js's own SyntaxError where it does not parse, and nothing sent anywhere
 * but this test's server and esm.sh, from the page or from its worker (this
 * test's server is the browser's proxy, and every other host fails to
 * resolve).
 *
 * It runs only with RETICHAT_BOOT_TESTS=1 (`npm run test:full`; deploy.sh
 * always sets it), as the other Chromium tests do.
 *
 * Run: RETICHAT_BOOT_TESTS=1 node --test browser_support_page.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { connect } from "node:net";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Identity } from "./lib/reticulum/index.js";
import { fromHex, toHex } from "./lib/reticulum/bytes.js";
import { addressHexOf } from "./lib/hashes.js";
import { MOVED_KEY, SESSION_DB_NAME } from "./lib/kv_store.js";
import { failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const htaccess = readFileSync(new URL("./.htaccess", import.meta.url), "utf8");
const POLICY = htaccess.match(/^\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s+"([^"]+)"\s*$/m)[1];

const BOOT_TESTS = process.env.RETICHAT_BOOT_TESTS === "1";
const chromiumTest = BOOT_TESTS ? test
    : (name, fn) => test(name, { skip: "RETICHAT_BOOT_TESTS is not 1: run `npm run test:full` (deploy.sh always does)" }, fn);

/** The session's storage's one object store (lib/kv_store.js): strings, under the keys localStorage had. */
const SESSION_STORE = "kv";

/** The curve library's modules, as vendored (lib/reticulum/vendor/noble.json), at the paths the page asks for them by;
 *  and its first, which lib/reticulum/crypto.js imports. */
const LIBRARY_FILES = Object.keys(JSON.parse(readFileSync(new URL("./lib/reticulum/vendor/noble.json", import.meta.url), "utf8")).files)
    .filter((file) => file.endsWith(".js")).map((file) => `/lib/reticulum/vendor/${file}`).sort();
const LIBRARY_ENTRY = "/lib/reticulum/vendor/noble-curves/ed25519.js";

/** Every host name but this machine's and esm.sh's (the import map's CDN) fails to resolve, in the pages and in their
 *  workers alike (switch-tests/app-e2e/session/lib.mjs). */
const ONLY_LOCAL = "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost , EXCLUDE esm.sh";

/** Playwright's Chromium, its proxy this test's server (servePage) on `port`; or null when the test was skipped for
 *  want of it. */
async function launchChromium(t, port) {
    let chromium;
    try {
        ({ chromium } = createRequire(new URL("../test-harnesses/distro-pipeline/package.json", import.meta.url))("playwright"));
    } catch {
        t.skip("no Playwright in ../test-harnesses/distro-pipeline");
        return null;
    }
    try {
        return await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage", `--proxy-server=http://127.0.0.1:${port}`, ONLY_LOCAL] });
    } catch (e) {
        if (/Executable doesn't exist/i.test(e?.message ?? "")) { t.skip("Playwright has no Chromium installed"); return null; }
        throw e;
    }
}

/**
 * In front of every page script, and of the session's shared worker's: WebCrypto as a browser without Ed25519 and
 * X25519 has it. The seven methods that take an algorithm or a key refuse either curve with NotSupportedError, as
 * such a browser does; everything else is left alone.
 */
function withoutCurves() {
    if (typeof SubtleCrypto === "undefined") return;
    const lacked = (algorithm) => /^(?:ed25519|x25519)$/i.test(typeof algorithm === "string" ? algorithm : String(algorithm?.name ?? ""));
    // Where each method takes the algorithm: importKey(format, keyData, algorithm, …), exportKey(format, key) the
    // key's own, the others first.
    for (const [method, algorithmOf] of [["generateKey", (args) => args[0]], ["importKey", (args) => args[2]], ["sign", (args) => args[0]],
        ["verify", (args) => args[0]], ["deriveBits", (args) => args[0]], ["deriveKey", (args) => args[0]], ["exportKey", (args) => args[1]?.algorithm]]) {
        const real = SubtleCrypto.prototype[method];
        SubtleCrypto.prototype[method] = function (...args) {
            return lacked(algorithmOf(args))
                ? Promise.reject(new DOMException("The algorithm is not supported", "NotSupportedError"))
                : real.apply(this, args);
        };
    }
}

/** In front of every page script: a browser without JavaScript modules, as lib/too_old.js asks it (a script element
 *  with no noModule). Its module scripts never run: servePage answers them 404. */
function withoutModules() {
    delete HTMLScriptElement.prototype.noModule;
}

/** In front of every page script: each call that reads or writes the page's storage, in order, in
 *  window.storageCalls: localStorage's and sessionStorage's, and IndexedDB's opening, listing and deleting of a
 *  database (the page's own scripts; the session's worker has none of these). */
function watchStorage() {
    const calls = (window.storageCalls = []);
    for (const method of ["getItem", "setItem", "removeItem", "clear", "key"]) {
        const real = Storage.prototype[method];
        Storage.prototype[method] = function (...args) {
            calls.push(`${this === window.localStorage ? "localStorage" : "sessionStorage"}.${method}${args.length ? ` ${args[0]}` : ""}`);
            return real.apply(this, args);
        };
    }
    for (const method of ["open", "deleteDatabase", "databases"]) {
        const real = IDBFactory.prototype[method];
        IDBFactory.prototype[method] = function (...args) {
            calls.push(`indexedDB.${method}${args.length ? ` ${args[0]}` : ""}`);
            return real.apply(this, args);
        };
    }
}

/**
 * The page from this directory, index.html with the nodes' policy, a config.json naming an exchange on this server,
 * and `/blank.html`, an empty page of the same origin to seed storage from. As `browser` says: with `curves: false`,
 * lib/session_worker.js with a module that refuses the curves (withoutCurves) put in front of its imports, so that it
 * runs in the session's shared worker before anything else does; with `library: false`, no curve library (its first
 * module answers 404); with `readable: false`, an app.js that does not parse; with `modules: false`, no module script
 * (both answer 404). `served` holds the path of every request, `asked` those for config.json or to the exchange, which
 * a page that goes no further never makes; the exchange answers nothing.
 *
 * It is the browser's proxy too (launchChromium), so it hears of every request for another host, from the pages and
 * from their workers alike: `elsewhere` holds each, refused, but for esm.sh's, which it carries.
 */
async function servePage({ curves = true, library = true, readable = true, modules = true } = {}) {
    const ROOT = fileURLToPath(new URL(".", import.meta.url));
    const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".png": "image/png", ".json": "application/json" };
    const served = [], asked = [], elsewhere = [], tunnels = new Set();
    const missing = new Set([...(library ? [] : [LIBRARY_ENTRY]), ...(modules ? [] : ["/lib/browser_check.js", "/app.js"])]);
    const server = createServer(async (req, res) => {
        if (req.headers.host !== `127.0.0.1:${server.address().port}`) {
            elsewhere.push(`${req.method} ${req.url}`);
            res.writeHead(403).end();
            return;
        }
        const path = new URL(req.url, "http://x").pathname;
        served.push(path);
        if (path === "/blank.html") {
            res.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" }).end("<!DOCTYPE html><title>blank</title>");
            return;
        }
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
        if (path === "/lib/__refuse_curves.js" && !curves) {
            res.writeHead(200, { "content-type": "text/javascript", "cache-control": "no-store" }).end(`(${withoutCurves})();\n`);
            return;
        }
        const file = join(ROOT, path.endsWith("/") ? `${path}index.html` : path);
        try {
            if (missing.has(path)) throw new Error("not served here");
            let data = await readFile(file);
            if (path === "/lib/session_worker.js" && !curves) data = Buffer.concat([Buffer.from("import './__refuse_curves.js';\n"), data]);
            if (path === "/app.js" && !readable) data = Buffer.concat([Buffer.from("const unreadable = ;\n"), data]);
            res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "cache-control": "no-store",
                ...(file.endsWith("index.html") ? { "content-security-policy": POLICY } : {}) }).end(data);
        } catch {
            res.writeHead(404).end();
        }
    });
    // An https request through the proxy: a tunnel to esm.sh, and none elsewhere.
    server.on("connect", (req, client, head) => {
        elsewhere.push(`CONNECT ${req.url}`);
        tunnels.add(client);
        client.on("error", () => {});
        if (req.url !== "esm.sh:443") {
            client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
            return;
        }
        const upstream = connect(443, "esm.sh", () => {
            client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
            if (head.length) upstream.write(head);
            upstream.pipe(client);
            client.pipe(upstream);
        });
        tunnels.add(upstream);
        upstream.on("error", () => client.destroy());
        client.on("close", () => upstream.destroy());
    });
    await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
    return {
        origin: `http://127.0.0.1:${server.address().port}`, port: server.address().port, served, asked, elsewhere,
        close() {
            for (const socket of tunnels) socket.destroy();
            server.closeAllConnections();
            server.close();
        },
    };
}

/** A failure bound for a test step: `promise`, or a failure naming `what` if it has not settled in `seconds`. Never a
 *  way to pass. */
function within(promise, what, seconds = 10) {
    let timer;
    const bound = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what}: not within ${seconds} s`)), seconds * 1000); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
}

/** `check()`'s first truthy value, asked again every 200 ms; a failure naming `what` if there is none in 30 s. */
async function until(check, what) {
    const end = Date.now() + 30_000;
    for (;;) {
        const value = await check();
        if (value) return value;
        if (Date.now() > end) throw new Error(`${what}: not within 30 s`);
        await new Promise((resolve) => setTimeout(resolve, 200));
    }
}

/** A private key as the page stores it (64 bytes, as hex), and its identity. */
async function newKey() {
    const hex = randomBytes(64).toString("hex");
    return { hex, identity: await Identity.fromPrivateKey(fromHex(hex)) };
}

/**
 * A profile stored as the page stores it: the identity's private key (a JSON string of hex), the Distro's (the hex
 * itself, not JSON), the delivery address's ratchets (a JSON string of base64), the ratchets known for others (an
 * object, received now), and a contact with its messages. `identity` and `distro` replace what is stored for either
 * key. `address` and `distroAddress`: the delivery addresses of the identity and of the Distro stored.
 */
async function profile({ identity, distro } = {}) {
    const me = await newKey();
    const ours = await newKey();
    const alice = await Identity.create();
    const own = addressHexOf(me.identity.publicKey, "lxmf.delivery");
    const contact = addressHexOf(alice.publicKey, "lxmf.delivery");
    const now = Date.now();
    return {
        hex: me.hex,
        address: own,
        distroAddress: addressHexOf(ours.identity.publicKey, "lxmf.delivery"),
        stored: {
            retichat_identity_private_key: identity ?? JSON.stringify(me.hex),
            retichat_distro_identity: distro ?? ours.hex,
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

/** `stored` as the session's storage holds it once the move from localStorage was made (lib/kv_store.js
 *  moveFromLocalStorage): the same strings under the same keys, and the move's own mark. */
const moved = (stored) => ({ ...stored, [MOVED_KEY]: "2026-11-30T12:00:00.000Z" });

/** What is stored for a key that is not one: 128 characters, but not hex. */
const NOT_A_KEY = "zz".repeat(64);

const TOO_OLD = "This browser is too old for Retichat";
const KEPT = "Your identity and messages stay on this device, untouched.";
const UPDATE = "Open this page in an up-to-date browser. On an iPhone or iPad every browser uses the same engine, so that means updating iOS.";
const MOVE = "If this device can't be updated, you can move your identity to another device: show your private key below, and import it there.";
const NO_MODULES = "This browser can't run JavaScript modules, which Retichat is made of.";
const NOT_LOADED = "Retichat couldn't load a part it needs";
const NO_LIBRARY = ["This browser's cryptography lacks X25519 or Ed25519, so Retichat loads a small library for them from this site, and it couldn't.",
    "Nothing stored on this device was read or changed. Reload the page to try again."];
const NOT_OPENED = ["Retichat found it on this device but couldn't open it, so it changed nothing.", "Your identity and messages stay on this device."];
const WHY_NOT_A_KEY = "Why: what is stored is not a private key of 128 hex characters.";
const SHOW_KEY = "🔑 Show my private key";
const NO_KEY = "No private key is stored in this browser.";
/** What lib/too_old.js's button reads when pressed: the session's storage first (never made where there is none),
 *  then, where that holds no key, localStorage. */
const READS_KEY = [`indexedDB.open ${SESSION_DB_NAME}`, "localStorage.getItem retichat_identity_private_key"];

/** Settings' two warnings over the private key it shows (App's Identity screen), which the page that says why shows
 *  over it too. */
const SETTINGS_WARNINGS = [...readFileSync(new URL("./app.js", import.meta.url), "utf8")
    .matchAll(/h\("div", \{ className: "secret-warning" \},\s*"([^"]+)"\)/g)].map((m) => m[1]);

/** The page in place of the app (lib/browser_check.js, lib/too_old.js): its title, its lines, why, and its buttons. */
const shown = (page) => page.evaluate(() => {
    const card = document.querySelector("#app > .onboarding.cannot-open");
    return {
        title: card.querySelector("h1").textContent,
        lines: [...card.querySelectorAll("p.subtitle")].map((p) => p.textContent),
        why: [...card.querySelectorAll("p.cannot-open-why")].map((p) => p.textContent),
        buttons: [...card.querySelectorAll("button")].map((b) => b.textContent),
    };
});

/** The page's storage calls so far (watchStorage). */
const storageCalls = (page) => page.evaluate(() => window.storageCalls);

/** Clicks the page's key button, and gives what it then shows: what it says, Settings' warnings, the key, and the
 *  page's buttons. */
async function pressShowKey(page) {
    await page.locator("#app > .cannot-open button", { hasText: SHOW_KEY }).click();
    await within(page.waitForFunction(() => document.querySelector("#app > .cannot-open .cannot-open-key")?.firstChild, null, { timeout: 0 }),
        "what the key button shows");
    return page.evaluate(() => {
        const card = document.querySelector("#app > .cannot-open");
        return {
            said: [...card.querySelectorAll(".cannot-open-key p")].map((e) => e.textContent),
            warnings: [...card.querySelectorAll(".secret-warning")].map((e) => e.textContent),
            key: [...card.querySelectorAll(".secret-value")].map((e) => e.textContent),
            buttons: [...card.querySelectorAll("button")].map((b) => b.textContent),
        };
    });
}

/** Clicks the page's key button, and checks what it shows: exactly `hex`, the identity's key as stored, under
 *  Settings' two warnings, with a button that hides it again and one that copies it. */
async function showsKey(page, hex) {
    assert.equal(SETTINGS_WARNINGS.length, 2, "Settings' two warnings, read from app.js");
    assert.deepEqual(await pressShowKey(page), { said: [], warnings: SETTINGS_WARNINGS, key: [hex], buttons: ["🙈 Hide private key", "⧉ Copy private key"] },
        "the stored key exactly, under Settings' two warnings, with a button that copies it");
}

/** lib/too_old.js's page, before its key button is pressed: the too-old title and its three lines, `why`, and the
 *  key button; and nothing read yet, so no key on the page. */
async function tooOld(page, why, hex = null) {
    assert.deepEqual(await shown(page), { title: TOO_OLD, lines: [KEPT, UPDATE, MOVE], why: [why], buttons: [SHOW_KEY] });
    assert.deepEqual(await storageCalls(page), [], "nothing read or written before the button is pressed");
    if (hex) assert.equal(await page.evaluate((hex) => document.documentElement.outerHTML.includes(hex), hex), false, "no key on the page before it is pressed");
}

/** Whatever of the welcome screen (App._renderOnboarding) is on the page. */
const welcome = (page) => page.evaluate(() => ({
    onboarding: [...document.querySelectorAll(".onboarding")].map((e) => e.className),
    importField: document.querySelector("#import-hex") !== null,
    createOrImport: [...document.querySelectorAll("button")].map((b) => b.textContent).filter((t) => /Create New Identity|Import Identity/.test(t)),
}));

/**
 * Every key and value in localStorage, the IndexedDB databases there are, and every key and value in the session's
 * storage (lib/kv_store.js), or null where it has no database (or what its database lacks). Read without making one.
 */
const storage = (page) => page.evaluate(async ([name, store]) => {
    const databases = (await indexedDB.databases()).map((d) => d.name).sort();
    const session = !databases.includes(name) ? null : await new Promise((resolve, reject) => {
        const opening = indexedDB.open(name);
        opening.onerror = () => reject(opening.error);
        opening.onsuccess = () => {
            const db = opening.result;
            if (!db.objectStoreNames.contains(store)) { db.close(); resolve(`a database without its store "${store}"`); return; }
            const tx = db.transaction(store, "readonly");
            const keys = tx.objectStore(store).getAllKeys(), values = tx.objectStore(store).getAll();
            tx.oncomplete = () => { db.close(); resolve(Object.fromEntries(keys.result.map((key, i) => [key, values.result[i]]))); };
            tx.onerror = () => reject(tx.error);
        };
    });
    return {
        stored: Object.fromEntries(Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i)).map((k) => [k, localStorage.getItem(k)])),
        databases,
        session,
    };
}, [SESSION_DB_NAME, SESSION_STORE]);

/** Before the page loads, from an empty page of its origin: `stored` in localStorage, each value the very string
 *  given, and `session`, when given, in the session's storage, as lib/kv_store.js keeps it in IndexedDB. */
async function seed(page, origin, { stored, session }) {
    await page.goto(`${origin}/blank.html`);
    await page.evaluate(async ([stored, session, name, store]) => {
        for (const [key, value] of Object.entries(stored)) localStorage.setItem(key, value);
        if (!session) return;
        await new Promise((resolve, reject) => {
            const opening = indexedDB.open(name, 1);
            opening.onupgradeneeded = () => opening.result.createObjectStore(store);
            opening.onerror = () => reject(opening.error);
            opening.onsuccess = () => {
                const db = opening.result;
                const tx = db.transaction(store, "readwrite");
                for (const [key, value] of Object.entries(session)) tx.objectStore(store).put(value, key);
                tx.oncomplete = () => { db.close(); resolve(); };
                tx.onerror = () => reject(tx.error);
            };
        });
    }, [stored, session, SESSION_DB_NAME, SESSION_STORE]);
}

/** `expression`'s value in the session's shared worker (lib/session_worker.js), over the browser's DevTools
 *  protocol, as switch-tests/app-e2e/session/lib.mjs reaches it; null while there is no shared worker. */
async function inWorker(browser, expression) {
    const cdp = await browser.newBrowserCDPSession();
    try {
        const { targetInfos } = await cdp.send("Target.getTargets");
        const workers = targetInfos.filter((target) => target.type === "shared_worker");
        if (workers.length === 0) return null;
        assert.equal(workers.length, 1, "one shared worker: the session's");
        const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: workers[0].targetId, flatten: false });
        const answer = await new Promise((resolve, reject) => {
            const heard = (event) => {
                if (event.sessionId !== sessionId || JSON.parse(event.message).id !== 1) return;
                cdp.off("Target.receivedMessageFromTarget", heard);
                resolve(JSON.parse(event.message));
            };
            cdp.on("Target.receivedMessageFromTarget", heard);
            cdp.send("Target.sendMessageToTarget", { sessionId, message: JSON.stringify({ id: 1, method: "Runtime.evaluate",
                params: { expression, awaitPromise: true, returnByValue: true } }) }).catch(reject);
        });
        await cdp.send("Target.detachFromTarget", { sessionId }).catch(() => {});
        const failed = answer.error ?? answer.result?.exceptionDetails;
        if (failed) throw new Error(`in the session's worker: ${failed.exception?.description ?? failed.text ?? failed.message}`);
        return answer.result?.result?.value ?? null;
    } finally {
        await cdp.detach().catch(() => {});
    }
}

/** Where this global's curves come from (lib/reticulum curves(), the instance the app's code uses), and the curve
 *  library's files it fetched (its Resource Timing). */
const curvesHere = async () => ({
    curves: await (await import(new URL("/lib/reticulum/crypto.js", location.href).href)).curves(),
    fetched: performance.getEntriesByType("resource").map((entry) => entry.name).filter((name) => new URL(name).pathname.startsWith("/lib/reticulum/vendor/")).sort(),
});

/** The same in the session's shared worker, once its session has started (SessionWorker.startSession: it opened the
 *  stored identity, and no stored key failed); else null. */
const CURVES_IN_WORKER = `(async () => globalThis.RetichatSession?.worker?.started === true ? (${curvesHere})() : null)()`;

/**
 * Both the page and the session's shared worker run on the curve library: lib/reticulum says each curve comes from
 * it, and each fetched every one of its files from lib/reticulum/vendor/ on this site; this server served each file
 * twice, to the page and to the worker.
 */
async function onTheLibrary(page, browser, served) {
    const fromHere = LIBRARY_FILES.map((path) => `${served.origin}${path}`);
    const library = { curves: { x25519: "library", ed25519: "library" }, fetched: fromHere };
    assert.deepEqual(await page.evaluate(curvesHere), library, "the page: X25519 and Ed25519 from the library, fetched from this site");
    assert.deepEqual(await until(() => inWorker(browser, CURVES_IN_WORKER), "the session started in the shared worker"), library,
        "the session's shared worker: X25519 and Ed25519 from the library, fetched from this site");
    assert.deepEqual(served.served.filter((path) => path.startsWith("/lib/reticulum/vendor/")).sort(), LIBRARY_FILES.flatMap((path) => [path, path]).sort(),
        "each of the library's files, from this server, once to the page and once to the worker");
}

/**
 * The app, open: its main view, with the identity whose delivery address is `address` (any, when none is given),
 * and in its header the address it sends as (App's sidebar): the Distro's, `distro`, labelled so, when one is
 * stored, else the identity's. Neither the welcome screen nor a page that says why it cannot open. Gives the
 * identity's address.
 */
async function opens(page, { address = null, distro = null } = {}) {
    await within(page.waitForFunction(() => document.querySelector("#app .sidebar .sidebar-hash"), null, { timeout: 0 }), "the app's main view", 30);
    const open = await page.evaluate(() => ({
        address: window.RetichatTest.identity().lxmfDest,
        header: [...document.querySelectorAll("#app .sidebar .sidebar-identity > :not(.copy-hash-btn)")].map((e) => e.textContent),
        onboarding: document.querySelectorAll(".onboarding").length,
        tooOld: window.RetichatTooOld.isShown(),
    }));
    assert.match(open.address, /^[0-9a-f]{32}$/);
    if (address) assert.equal(open.address, address, "the stored identity");
    assert.deepEqual(open, { address: open.address, header: distro ? ["distro", `${distro.slice(0, 12)}…`] : [`${open.address.slice(0, 12)}…`], onboarding: 0, tooOld: false },
        "the main view, sending as the stored Distro where there is one: no welcome screen, no page that says why it cannot open");
    return open.address;
}

/**
 * Runs `run({ page, served, browser, pageErrors })` on the real page in Chromium, as `browser` is (servePage, and
 * the page's own scripts: no curves where `curves` is false, no modules where `modules` is), over `stored` in
 * localStorage and `session` in the session's storage (seed). Then, whatever the case: no dialog, no page error but
 * those `errors` matches, and nothing sent anywhere but this test's server and esm.sh, from the page or its worker.
 */
async function inBrowser(t, { browser: as = {}, stored = {}, session = null, errors = null }, run) {
    const served = await servePage(as);
    try {
        const browser = await launchChromium(t, served.port);
        if (!browser) return;
        try {
            const context = await browser.newContext({ serviceWorkers: "block" });
            if (as.curves === false) await context.addInitScript(withoutCurves);
            if (as.modules === false) await context.addInitScript(withoutModules);
            await context.addInitScript(watchStorage);
            const page = await context.newPage();
            const pageErrors = [], dialogs = [];
            page.on("pageerror", (e) => pageErrors.push(`${e.name}: ${e.message}`));
            page.on("dialog", (d) => { dialogs.push(d.message()); d.dismiss().catch(() => {}); });

            await seed(page, served.origin, { stored, session });
            await page.goto(`${served.origin}/index.html`);
            await run({ page, served, browser, pageErrors });

            assert.deepEqual([dialogs, pageErrors.filter((e) => !errors?.test(e)), served.elsewhere.filter((r) => r !== "CONNECT esm.sh:443")], [[], [], []],
                "no dialog, no error, nothing sent anywhere but this machine and esm.sh, from the page or from its worker");
            await context.close();
        } finally {
            await browser.close();
        }
    } finally {
        served.close();
    }
}

/**
 * Where the page stops: once it shows the page that says why it cannot open, runs `check()`; then the rest that holds
 * wherever it stops: no welcome screen; localStorage and the session's storage byte for byte as `stored` and `session`
 * were, no IndexedDB database made, and no call that writes localStorage or deletes a database (watchStorage); nothing
 * asked of the exchange, and no session worker.
 */
async function stopsHere(page, served, { stored = {}, session = null }, check) {
    await within(page.waitForFunction(() => document.querySelector("#app > .onboarding.cannot-open > h1"), null, { timeout: 0 }),
        "the page that says why Retichat cannot open");
    await check();
    assert.deepEqual((await storageCalls(page)).filter((call) => /\.(?:setItem|removeItem|clear|deleteDatabase)\b/.test(call)), [],
        "no call that writes localStorage or deletes a database");
    assert.deepEqual(await welcome(page), { onboarding: ["onboarding cannot-open"], importField: false, createOrImport: [] },
        "never the welcome screen, whose Create and Import would write over the key");
    assert.deepEqual(await storage(page), { stored, databases: session ? [SESSION_DB_NAME] : [], session },
        "every key and value stored as it was, byte for byte, and no IndexedDB database made");
    assert.deepEqual([served.asked, served.served.filter((path) => path === "/lib/session_worker.js")], [[], []],
        "nothing asked of the exchange, and no session worker: the app goes no further");
}

/** Why lib/too_old.js says this browser cannot read the app's code: the SyntaxError app.js's own load reported, the
 *  one page error. */
function unreadableWhy(pageErrors) {
    assert.equal(pageErrors.length, 1, `app.js's SyntaxError, and no other error: ${pageErrors.join("; ")}`);
    const [, message] = pageErrors[0].match(/^SyntaxError: (.+)$/);
    return `This browser can't read Retichat's code (${message}).`;
}

chromiumTest("a browser whose WebCrypto lacks Ed25519 and X25519, a profile stored: the app opens with that identity, its Distro and its contact, on the curve library, which the page and the session's shared worker each fetch from lib/reticulum/vendor/ on this site; not the too-old page", async (t) => {
    const { address, distroAddress, stored } = await profile();
    await inBrowser(t, { browser: { curves: false }, stored }, async ({ page, served, browser }) => {
        await opens(page, { address, distro: distroAddress });
        assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll("#app .contact-list .contact-item .contact-name")].map((e) => e.textContent)),
            ["Alice"], "the profile's contact");
        await onTheLibrary(page, browser, served);
    });
});

chromiumTest("a browser whose WebCrypto lacks Ed25519 and X25519, nothing stored: the welcome screen, and Create makes an identity on the curve library whose stored key opens to it outside the browser; the session's shared worker opens it on the library too", async (t) => {
    await inBrowser(t, { browser: { curves: false } }, async ({ page, served, browser }) => {
        await within(page.waitForFunction(() => document.querySelector("#app > .onboarding:not(.cannot-open)"), null, { timeout: 0 }), "the welcome screen", 30);
        assert.deepEqual((await welcome(page)).createOrImport, ["✨ Create New Identity", "📥 Import Identity"], "the welcome screen, not the too-old page");
        await page.getByRole("button", { name: /Create New Identity/ }).click();
        await page.getByRole("button", { name: /Enter Retichat/ }).click();
        const address = await opens(page);
        const key = await until(async () => (await storage(page)).session?.retichat_identity_private_key, "the new identity's key in the session's storage");
        const made = await Identity.fromPrivateKey(fromHex(JSON.parse(key)));
        assert.equal(addressHexOf(made.publicKey, "lxmf.delivery"), address,
            "the key the library made opens to the identity shown, on Node's own WebCrypto: a true key pair");
        await onTheLibrary(page, browser, served);
    });
});

chromiumTest("a browser whose WebCrypto lacks Ed25519 and X25519, where the curve library cannot be loaded, a profile stored: the page says Retichat couldn't load a part it needs, and why, with no key button; nothing reads storage, and nothing stored changes", async (t) => {
    const { stored } = await profile();
    await inBrowser(t, { browser: { curves: false, library: false }, stored }, async ({ page, served }) => {
        await stopsHere(page, served, { stored }, async () => {
            const { why, ...rest } = await shown(page);
            assert.deepEqual(rest, { title: NOT_LOADED, lines: NO_LIBRARY, buttons: [] }, "no key button: nothing is read");
            assert.equal(why.length, 1);
            assert.ok(why[0].startsWith(`Why: this browser's WebCrypto lacks X25519 and Ed25519, and the library for it could not be loaded from ${served.origin}${LIBRARY_ENTRY}: `),
                `why: the library's first module, from this site, did not load (${why[0]})`);
            assert.deepEqual(await storageCalls(page), [], "nothing read or written");
        });
    });
});

chromiumTest("a browser that cannot read the app's code (app.js does not parse), a profile stored: lib/too_old.js's too-old page with all three lines and why; nothing reads storage until its key button is pressed, which shows exactly the stored key with Settings' warnings; nothing stored changes", async (t) => {
    const { hex, stored } = await profile();
    await inBrowser(t, { browser: { readable: false }, stored, errors: /^SyntaxError: / }, async ({ page, served, pageErrors }) => {
        await stopsHere(page, served, { stored }, async () => {
            await tooOld(page, unreadableWhy(pageErrors), hex);
            await showsKey(page, hex);
            assert.deepEqual(await storageCalls(page), READS_KEY, "read when pressed: the session's storage (there is none), then localStorage");
        });
    });
});

chromiumTest("a browser that cannot read the app's code, nothing stored: lib/too_old.js's too-old page; its key button says no private key is stored, and makes no database", async (t) => {
    await inBrowser(t, { browser: { readable: false }, errors: /^SyntaxError: / }, async ({ page, served, pageErrors }) => {
        await stopsHere(page, served, {}, async () => {
            await tooOld(page, unreadableWhy(pageErrors));
            assert.deepEqual(await pressShowKey(page), { said: [NO_KEY], warnings: [], key: [], buttons: [SHOW_KEY] });
            assert.deepEqual(await storageCalls(page), READS_KEY);
        });
    });
});

chromiumTest("a browser that cannot read the app's code, the profile moved into the session's storage and its identity key changed since, localStorage holding the old one: the key button shows the session's key, read from its IndexedDB database alone; nothing stored changes, in either", async (t) => {
    const old = await profile();
    const now = await profile();
    await inBrowser(t, { browser: { readable: false }, stored: old.stored, session: moved(now.stored), errors: /^SyntaxError: / }, async ({ page, served, pageErrors }) => {
        await stopsHere(page, served, { stored: old.stored, session: moved(now.stored) }, async () => {
            await tooOld(page, unreadableWhy(pageErrors), now.hex);
            await showsKey(page, now.hex);
            assert.deepEqual(await storageCalls(page), [`indexedDB.open ${SESSION_DB_NAME}`], "the session's storage, which holds the key: localStorage is not read");
        });
    });
});

chromiumTest("a browser without JavaScript modules, a profile stored: lib/too_old.js's too-old page says so; nothing reads storage until its key button is pressed, which shows exactly the stored key with Settings' warnings; nothing stored changes", async (t) => {
    const { hex, stored } = await profile();
    await inBrowser(t, { browser: { modules: false }, stored }, async ({ page, served }) => {
        await stopsHere(page, served, { stored }, async () => {
            await tooOld(page, NO_MODULES, hex);
            await showsKey(page, hex);
            assert.deepEqual(await storageCalls(page), READS_KEY);
        });
    });
});

chromiumTest("an identity key stored that is not a key: the page says it couldn't be opened and why, offers no key to show, and nothing stored changes", async (t) => {
    const { stored } = await profile({ identity: JSON.stringify(NOT_A_KEY) });
    await inBrowser(t, { stored }, async ({ page, served }) => {
        await stopsHere(page, served, { stored }, async () => {
            assert.deepEqual(await shown(page), { title: "Your identity couldn't be opened", lines: NOT_OPENED, why: [WHY_NOT_A_KEY], buttons: [] },
                "no key button: what is stored is not a key");
        });
    });
});

chromiumTest("a good identity key and a Distro key stored that is not one: the page says the Distro identity couldn't be opened and why; its key button shows exactly the stored identity key with Settings' warnings; both keys, and all else stored, stay as they were", async (t) => {
    const { hex, stored } = await profile({ distro: NOT_A_KEY });
    await inBrowser(t, { stored }, async ({ page, served }) => {
        await stopsHere(page, served, { stored }, async () => {
            assert.deepEqual(await shown(page), { title: "Your Distro identity couldn't be opened", lines: NOT_OPENED, why: [WHY_NOT_A_KEY], buttons: [SHOW_KEY] });
            await showsKey(page, hex);
            const keys = await page.evaluate(() => [localStorage.getItem("retichat_identity_private_key"), localStorage.getItem("retichat_distro_identity")]);
            assert.deepEqual(keys, [stored.retichat_identity_private_key, NOT_A_KEY], "both keys byte for byte");
        });
    });
});

chromiumTest("a profile moved into the session's storage whose Distro key is not one, an older profile left in localStorage: the page says the Distro identity couldn't be opened; its key button shows the session's identity key, not localStorage's; nothing stored changes, in either", async (t) => {
    const old = await profile();
    const now = await profile({ distro: NOT_A_KEY });
    await inBrowser(t, { stored: old.stored, session: moved(now.stored) }, async ({ page, served }) => {
        await stopsHere(page, served, { stored: old.stored, session: moved(now.stored) }, async () => {
            assert.deepEqual(await shown(page), { title: "Your Distro identity couldn't be opened", lines: NOT_OPENED, why: [WHY_NOT_A_KEY], buttons: [SHOW_KEY] });
            await showsKey(page, now.hex);
        });
    });
});
