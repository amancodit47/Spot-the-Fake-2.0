import test from "node:test";
import assert from "node:assert/strict";
import { createDiagnosticLogger } from "../diagnostics.mjs";

test("development diagnostics emit structured fields without URL paths, queries, or credentials", async () => {
    const entries = [];
    const log = createDiagnosticLogger({ getInstallType: async () => "development", write: (...args) => entries.push(args) });
    await log("analysis_submitted", { endpoint: "/api/v1/precheck", url: "https://user:secret@bank.example/private/path?token=abc", source: "url_precheck" });
    assert.deepEqual(entries[0], ["[Spot the Fake diagnostic]", {
        event: "analysis_submitted", endpoint: "/api/v1/precheck", origin: "https://bank.example", hostname: "bank.example", source: "url_precheck"
    }]);
    assert.equal(JSON.stringify(entries).includes("secret"), false);
    assert.equal(JSON.stringify(entries).includes("private"), false);
    assert.equal(JSON.stringify(entries).includes("abc"), false);
});

test("production diagnostics remain silent", async () => {
    let writes = 0;
    const log = createDiagnosticLogger({ getInstallType: async () => "normal", write: () => writes++ });
    await log("navigation_detected", { url: "https://example.com/path?private=1" });
    assert.equal(writes, 0);
});

test("bypass diagnostics expose rule metadata and a URL fingerprint without paths or queries", async () => {
    const entries = [];
    const log = createDiagnosticLogger({ getInstallType: async () => "development", write: (...args) => entries.push(args) });
    await log("bypass_rule_installed", {
        rule_id: 50001, cached_rule_id: 48395, tab_id: 4242, priority: 200,
        action_type: "allow", resource_types: "main_frame", tab_ids: "4242",
        expires_at: 1_900_000_000_000, url_fingerprint: "a".repeat(64)
    });
    const serialized = JSON.stringify(entries);
    assert.match(serialized, /48395/);
    assert.match(serialized, /4242/);
    assert.match(serialized, /a{64}/);
    assert.equal(serialized.includes("/path"), false);
    assert.equal(serialized.includes("private"), false);
});

test("bypass correlation diagnostics preserve correlation, tab, generation, rule and event stage", async () => {
    const entries = [];
    const log = createDiagnosticLogger({ getInstallType: async () => "development", write: (...args) => entries.push(args) });
    await log("bypass_navigation_stage", {
        correlation_id: "8a11bb22-cc33-4dd4-8ee5-ff6677889900", tab_id: 1724157152,
        navigation_generation: 17, rule_id: 50000, event_stage: "main_frame_bypass_consumption",
        result: "accepted", url_fingerprint: "c".repeat(64), url: "https://host.invalid/path?secret=x"
    });
    const fields = entries[0][1];
    assert.equal(fields.correlation_id, "8a11bb22-cc33-4dd4-8ee5-ff6677889900");
    assert.equal(fields.tab_id, 1724157152);
    assert.equal(fields.navigation_generation, 17);
    assert.equal(fields.rule_id, 50000);
    assert.equal(fields.event_stage, "main_frame_bypass_consumption");
    assert.equal(JSON.stringify(fields).includes("/path"), false);
    assert.equal(JSON.stringify(fields).includes("secret"), false);
});
