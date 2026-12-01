/**
 * The page's Content-Security-Policy (.htaccess, on index.html and the
 * session's shared worker script only, LXMF_BEHAVIOUR.md §11.1) against
 * what the page loads:
 *
 *   - script-src is this origin, exactly the hosts index.html's importmap and
 *     script tags name (esm.sh), and the inline importmap by the hash of its
 *     exact text; no 'unsafe-inline', and index.html has no other inline
 *     script. Change a byte of the importmap and this test says which hash
 *     the policy must carry;
 *   - no 'unsafe-eval': the importmap holds only `buffer`, and nothing the
 *     page loads from this repository evaluates a string; the harness pages
 *     (debug.html, debug-standalone.html) map every module as index.html
 *     does, so they run what it ships;
 *   - the directives the page needs and the walls it must keep (object-src,
 *     base-uri, frame-ancestors, img/media for attachment blobs, connect-src
 *     for this origin, each production node's exchange and esm.sh);
 *   - the boot gate (deploy.sh boot_gate_js) reads this same line from the
 *     same file, so the page is booted under exactly what it is served with.
 *
 * That the page boots under it with no violation is the boot gate's to show
 * (deploy_gates.test.mjs, and every deploy).
 *
 * Run: node --test content_security_policy.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { failOnSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

const read = (f) => readFileSync(new URL(`./${f}`, import.meta.url), "utf8");
const htaccess = read(".htaccess");
const index = read("index.html");

/** The policy's value and the block that sets it. */
function policy() {
    const lines = [...htaccess.matchAll(/^\s*Header\s+(?:always\s+)?set\s+Content-Security-Policy\s+"([^"]+)"\s*$/gm)];
    assert.equal(lines.length, 1, "one Content-Security-Policy line in .htaccess");
    const value = lines[0][1];
    const directives = new Map(value.split(";").map((d) => d.trim()).filter(Boolean).map((d) => {
        const [name, ...sources] = d.split(/\s+/);
        return [name, sources];
    }));
    return { value, directives, at: lines[0].index };
}

/** index.html's script elements: [{attrs, text}]. */
const scripts = () => [...index.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)].map((m) => ({ attrs: m[1], text: m[2] }));

test("script-src: this origin, exactly the importmap's hosts, and the inline importmap by its hash; nothing else inline", () => {
    const { directives } = policy();
    const scriptSrc = directives.get("script-src");
    assert.ok(scriptSrc, "a script-src");
    assert.ok(!scriptSrc.includes("'unsafe-inline'"), "no 'unsafe-inline'");

    const inline = scripts().filter((s) => !/\bsrc\s*=/.test(s.attrs));
    assert.deepEqual(inline.map((s) => s.attrs.trim()), ['type="importmap"'], "the importmap is the page's one inline script");
    const hash = `'sha256-${createHash("sha256").update(inline[0].text, "utf8").digest("base64")}'`;
    const hashes = scriptSrc.filter((s) => s.startsWith("'sha"));
    assert.deepEqual(hashes, [hash], `the policy carries the importmap's hash, ${hash}, and no other`);

    // Every host a script can come from: the importmap's targets and src attributes.
    const map = JSON.parse(inline[0].text).imports;
    const urls = [...Object.values(map), ...scripts().map((s) => s.attrs.match(/\bsrc\s*=\s*"([^"]+)"/)?.[1]).filter(Boolean)];
    const hosts = [...new Set(urls.filter((u) => /^https?:/.test(u)).map((u) => new URL(u).origin))].sort();
    assert.deepEqual(hosts, ["https://esm.sh"], "(the importmap's hosts today)");
    const sources = scriptSrc.filter((s) => !s.startsWith("'"));
    assert.deepEqual(sources.sort(), hosts, "script-src names exactly those hosts");
    assert.deepEqual(scriptSrc.filter((s) => s.startsWith("'") && !s.startsWith("'sha")), ["'self'"],
        "this origin; no 'unsafe-eval' (nothing the page loads evaluates a string, below)");
});

/** The importmap of an HTML page in this repo, parsed. */
const importmap = (page) => JSON.parse(read(page).match(/<script type="importmap">([\s\S]*?)<\/script>/)[1]).imports;

test("the importmap holds only buffer, nothing the page loads from here evaluates a string, and the harness pages map every module as the app does", () => {
    assert.deepEqual(importmap("index.html"), { buffer: "https://esm.sh/buffer@6.0.3" },
        "the one outside module; the network code is lib/reticulum, lib/post and lib/lxmf, on WebCrypto");
    // Every module app.js reaches by relative import: none calls eval or
    // builds a Function from a string, which the policy (no 'unsafe-eval')
    // would refuse.
    const seen = new Set();
    const walk = (file) => {
        if (seen.has(file)) return;
        seen.add(file);
        const text = read(file);
        assert.doesNotMatch(text, /\bnew Function\s*\(|(?<![.\w])Function\s*\(\s*["'`]|(?<![.\w])eval\s*\(/, `${file} evaluates no string`);
        for (const [, spec] of text.matchAll(/(?:^|[\s;])(?:import|export)\s[^"'`;]*?from\s*["']([^"']+)["']|import\s*\(\s*["']([^"']+)["']\s*\)/gm)) {
            if (spec?.startsWith(".")) walk(join(dirname(file), spec).replaceAll("\\", "/"));
        }
    };
    walk("app.js");
    assert.ok(seen.has("lib/reticulum/index.js") && seen.has("lib/post/post_interface.js") && seen.has("lib/lxmf/index.js"), [...seen].join(" "));
    assert.ok(![...seen].some((f) => f.startsWith("lib/rns/") || f.startsWith("lib/shims/")), "and nothing of the old code");
    // debug.html says it carries an "Identical import map to index.html: the
    // harness runs the REAL stack", and debug-standalone.html loads the same
    // stack: neither may run a different build of anything.
    for (const page of ["debug.html", "debug-standalone.html"]) {
        assert.deepEqual(importmap(page), importmap("index.html"), `${page} maps every module as index.html does`);
    }
});

test("the walls and what the page needs: objects, base, framing, forms, styles, attachment blobs, the exchanges", () => {
    const { directives } = policy();
    const d = (name) => directives.get(name) ?? [];
    assert.deepEqual(d("default-src"), ["'self'"]);
    assert.deepEqual(d("object-src"), ["'none'"]);
    assert.deepEqual(d("base-uri"), ["'self'"]);
    assert.deepEqual(d("frame-ancestors"), ["'none'"]);
    assert.deepEqual(d("form-action"), ["'self'"]);
    assert.deepEqual(d("style-src"), ["'self'"], "style.css; the DOM sets the rest (el.style)");
    assert.deepEqual(d("img-src").sort(), ["'self'", "blob:", "data:"].sort());
    assert.deepEqual(d("media-src").sort(), ["'self'", "blob:"].sort());

    // connect-src: this origin (config.json, the node's own exchange), each
    // production node's exchange as a config.json may name it, and esm.sh.
    // PostInterface requests <exchangeUrl>/v1/…, so each is a path prefix.
    const connect = d("connect-src");
    const app = read("app.js");
    const fallback = app.match(/const DEFAULT_CONFIG = \{[\s\S]*?exchangeUrl: "([^"]+)"/)[1];
    assert.equal(fallback, "https://retichat.com/reticulum");
    for (const exchange of [fallback, "https://selectivesubconscious.com/reticulum"]) {
        assert.ok(connect.includes(`${exchange}/`), `connect-src allows ${exchange}/…`);
    }
    assert.deepEqual(connect.sort(), ["'self'", "https://esm.sh", "https://retichat.com/reticulum/",
        "https://selectivesubconscious.com/reticulum/"].sort(), "and nothing else");
    assert.match(read("lib/post/post_interface.js"), /this\.fetch\(this\.url \+ path, /,
        "(the exchange is requested under its base URL)");
});

test("set on the app's document and the session's worker script only, by mod_headers, beside the cache policy", () => {
    // The session's shared worker (lib/session_worker.js, LXMF_BEHAVIOUR.md
    // §11.1) makes the client's connections, and a worker takes its policy
    // from its own script's headers: the policy is set on that script too.
    const { at } = policy();
    const before = htaccess.slice(0, at);
    const open = before.lastIndexOf("<Files");
    assert.notEqual(open, -1);
    assert.equal(before.slice(open).trim(), '<FilesMatch "^(index\\.html|session_worker\\.js)$">',
        "inside <FilesMatch> of the app's document and the session's worker script: never the exchange's or anyone else's pages");
    assert.ok(existsSync(new URL("./lib/session_worker.js", import.meta.url)), "(the session's worker script)");
    assert.ok(before.lastIndexOf("<IfModule mod_headers.c>") > before.lastIndexOf("</IfModule>"), "inside <IfModule mod_headers.c>");
});

test("the boot gate reads this line from this file", () => {
    const { value } = policy();
    const gate = execFileSync("/bin/bash", ["-c", 'source "$1" && boot_gate_js', "_", new URL("./deploy.sh", import.meta.url).pathname],
        { encoding: "utf8", env: { PATH: process.env.PATH } });
    const source = gate.match(/const CSP_LINE = (\/.+\/m);/)?.[1];
    assert.ok(source, "the gate has its CSP_LINE");
    const regex = new Function(`return ${source};`)();
    assert.equal(htaccess.match(regex)?.[1], value, "and it reads the same value");
    assert.match(gate, /join\(ROOT, "\.htaccess"\)/, "from the .htaccess of the directory it boots");
    assert.match(gate, /"content-security-policy": csp/, "and serves it");
    assert.match(gate, /addEventListener\("securitypolicyviolation"/, "and fails on any violation");
});
