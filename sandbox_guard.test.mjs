/**
 * REGRESSION GUARD — what a test's code throws never hides in a log.
 *
 * The root tests run app.js's own methods, compiled over environments of
 * their own (test_app_source.mjs). Until 2026-12-01 a throw there could pass
 * unseen: lib/'s emitters catch what a listener throws and only report it
 * (lib/reticulum/emitter.js onListenerError), and app.js's catches only log.
 * send_queue.test.mjs's sandbox lacked STAMP_CANCELLED: the propagated
 * copy's "failed" listener threw a ReferenceError, "a listener for "failed"
 * threw" was logged, the listener's work was never done, and the test
 * passed. test_app_source.mjs failOnSilentThrows makes such a throw fail the
 * test it happened in. These pin that it keeps what it should, that what it
 * keeps fails the test, and that every root test file turns it on.
 *
 * Run: node --test sandbox_guard.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { readdirSync, readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { Emitter } from "./lib/reticulum/emitter.js";
import { Endpoint } from "./lib/reticulum/endpoint.js";
import { LxmfClient } from "./lib/lxmf/client.js";
import { PostInterface } from "./lib/post/post_interface.js";
import { appTopLevelNames, constValue, failOnSilentThrows, takeSilentThrows } from "./test_app_source.mjs";

failOnSilentThrows();

/** `fn` with the base emitter's own report (console.error) kept off the test's output. */
function quietly(fn) {
    const error = console.error;
    console.error = () => {};
    try { return fn(); } finally { console.error = error; }
}

test("every root test file turns the guard on, after its imports", () => {
    const here = new URL(".", import.meta.url);
    const files = readdirSync(here).filter((f) => f.endsWith(".test.mjs"));
    assert.ok(files.length > 50, "the root test files are found");
    const without = files.filter((f) => !/^failOnSilentThrows\(\);$/m.test(readFileSync(new URL(f, here), "utf8")));
    assert.deepEqual(without, [], "each calls failOnSilentThrows() at its top level");
});

test("a listener that throws is kept, on any of lib/'s emitters, and the others still hear the event", () => {
    const heard = [];
    const emitter = new Emitter();
    emitter.on("failed", () => { throw new ReferenceError("STAMP_CANCELLED is not defined"); });
    emitter.on("failed", () => heard.push("the next listener"));
    quietly(() => emitter.emit("failed"));
    assert.deepEqual(heard, ["the next listener"], "lib/reticulum/emitter.js: one that throws does not stop the others");
    // The emitters that report on their own `log` (Endpoint, LxmfClient, PostInterface).
    for (const kind of [Endpoint, LxmfClient, PostInterface]) {
        kind.prototype.onListenerError.call({ log() {}, constructor: kind }, "message", new TypeError(`${kind.name}'s listener`));
    }
    const kept = takeSilentThrows();
    assert.equal(kept.length, 4);
    assert.match(kept[0], /^a listener for "failed" of Emitter threw ReferenceError: STAMP_CANCELLED is not defined/);
    assert.match(kept[1], /^a listener for "message" of Endpoint threw TypeError: Endpoint's listener/);
    assert.match(kept[2], /^a listener for "message" of LxmfClient threw TypeError: LxmfClient's listener/);
    assert.match(kept[3], /^a listener for "message" of PostInterface threw TypeError: PostInterface's listener/);
});

test("a name app.js binds at its top level, read where its sandbox does not give it, is the ReferenceError it was, and kept", () => {
    const names = appTopLevelNames();
    for (const name of ["STAMP_CANCELLED", "MsgStore", "RnsClient", "toHex", "Rfed", "sessionStepDown"]) {
        assert.ok(names.includes(name), `${name} is one of them`);
    }
    // Unbound: read through the global object, as a method compiled over an environment that lacks it reads it.
    assert.throws(() => new Function("return STAMP_CANCELLED;")(), (e) => e instanceof ReferenceError && e.message === "STAMP_CANCELLED is not defined");
    const kept = takeSilentThrows();
    assert.equal(kept.length, 1);
    assert.match(kept[0], /^STAMP_CANCELLED, which app\.js binds at its top level, was read where its sandbox does not give it: ReferenceError/);
    // Given by its environment, from app.js's own source: nothing is kept.
    const given = new Function("STAMP_CANCELLED", "return STAMP_CANCELLED;")(constValue("STAMP_CANCELLED"));
    assert.equal(given, "its stamp was cancelled");
    assert.deepEqual(takeSilentThrows(), []);
    // A write to one is kept as well: sloppy code would otherwise make it a global of the test's own.
    new Function("STAMP_CANCELLED = 'x';")();
    assert.match(takeSilentThrows()[0] ?? "", /^STAMP_CANCELLED, which app\.js binds at its top level, was written where its sandbox does not give it/);
});

test("what the guard keeps fails the test it was kept in, saying what and where; the file's other tests pass", () => {
    const dir = mkdtempSync(join(tmpdir(), "sandbox-guard-"));
    try {
        const file = join(dir, "fixture.test.mjs");
        writeFileSync(file, `
import test from "node:test";
import { Emitter } from ${JSON.stringify(new URL("./lib/reticulum/emitter.js", import.meta.url).href)};
import { failOnSilentThrows } from ${JSON.stringify(new URL("./test_app_source.mjs", import.meta.url).href)};
failOnSilentThrows();
console.error = () => {};
test("a listener throws", () => {
    const e = new Emitter();
    e.on("failed", () => { throw new ReferenceError("STAMP_CANCELLED is not defined"); });
    e.emit("failed");
});
test("a sandbox reads a name it lacks, caught and logged by the code", () => {
    try { new Function("return MsgStore.get('x');")(); } catch (e) { /* app.js's catch logs it */ }
});
test("nothing thrown", () => {});
`);
        // A run of its own, not a child of this one's test runner (which NODE_TEST_CONTEXT would make it).
        const { NODE_TEST_CONTEXT, ...env } = process.env;
        const run = spawnSync(process.execPath, ["--test", "--test-force-exit", file], { encoding: "utf8", env });
        const out = run.stdout + run.stderr;
        assert.notEqual(run.status, 0, "the run fails");
        assert.match(out, /✖ a listener throws/);
        assert.match(out, /a listener for "failed" of Emitter threw ReferenceError: STAMP_CANCELLED is not defined/);
        assert.match(out, /✖ a sandbox reads a name it lacks, caught and logged by the code/);
        assert.match(out, /MsgStore, which app\.js binds at its top level, was read where its sandbox does not give it/);
        assert.match(out, /✔ nothing thrown/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});
