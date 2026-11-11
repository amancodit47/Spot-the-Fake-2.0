import test from "node:test";
import assert from "node:assert/strict";
import {
    CHECK_BEFORE_EXPIRED_MESSAGE,
    CHECK_BEFORE_TTL_MS,
    canIssueCheckBeforeNavigation,
    classifyCheckBeforeResult,
    consumeCheckBeforeProceed,
    createCheckBeforeRecord,
    createCheckBeforeStartClaims,
    getCheckBeforeDisplayUrl,
    isCheckBeforeAssessmentCurrent,
    isCheckBeforeRecordValid,
    normalizeCheckBeforeTarget,
    pruneCheckBeforeRecords,
    removeCheckBeforeRecord,
    removeCheckBeforeRecordsForTab,
    transitionCheckBefore
} from "../check-before.mjs";
import { sanitizeUrlForDisplay } from "../url-privacy.mjs";

const NOW = 1_800_000_000_000;
const REFERENCE = "8a29a571-609c-4a86-9a7b-7d50a786b97c";
const OTHER_REFERENCE = "1405baf2-4ff3-42fc-9a6d-cd506aa4fd3e";
const GATE = `chrome-extension://test-id/check-before.html?ref=${REFERENCE}`;
const DESTINATION = "https://example.com/path?token=private-value";

function pendingRecord(target = DESTINATION, reference = REFERENCE, tabId = 7) {
    return createCheckBeforeRecord(target, tabId, reference, NOW);
}

test("display URL contract uses only the sanitized displayUrl string", () => {
    const displayUrl = sanitizeUrlForDisplay(DESTINATION);
    const rendered = getCheckBeforeDisplayUrl({ displayUrl, targetUrl: "https://secret.example/private?token=do-not-render" });
    assert.equal(rendered, displayUrl);
    assert.equal(rendered.includes("private-value"), false);
    assert.equal(rendered.includes("do-not-render"), false);
    assert.equal(getCheckBeforeDisplayUrl({ displayUrl: 42, targetUrl: DESTINATION }), "Destination unavailable");
    assert.equal(getCheckBeforeDisplayUrl({ targetUrl: DESTINATION }), "Destination unavailable");
});

test("checking page consumes the background displayUrl contract and contains no target URL in its own URL", async () => {
    const { readFile } = await import("node:fs/promises");
    const source = await readFile(new URL("../check-before.js", import.meta.url), "utf8");
    const background = await readFile(new URL("../background.js", import.meta.url), "utf8");
    assert.match(source, /getCheckBeforeDisplayUrl\(response\)/);
    assert.doesNotMatch(source, /response\.targetUrl/);
    assert.match(source, /new URLSearchParams\(location\.search\)/);
    assert.match(source, /params\.get\("ref"\)/);
    const pageUrlBuilder = background.slice(background.indexOf("function checkBeforePageUrl("), background.indexOf("function", background.indexOf("function checkBeforePageUrl(") + 10));
    assert.match(pageUrlBuilder, /check-before\.html\?ref=/);
    assert.doesNotMatch(pageUrlBuilder, /targetUrl/);
    assert.equal(GATE.includes("example.com"), false);
});

test("URL validation permits only normalized HTTP(S) destinations without credentials", () => {
    assert.equal(normalizeCheckBeforeTarget("https://Example.com:443/a"), "https://example.com/a");
    assert.equal(normalizeCheckBeforeTarget("javascript:alert(1)"), null);
    assert.equal(normalizeCheckBeforeTarget("https://user:pass@example.com/"), null);
    assert.equal(normalizeCheckBeforeTarget(`https://example.com/${"a".repeat(4090)}`), null);
    assert.equal(normalizeCheckBeforeTarget("https://example.com/\npath"), null);
});

test("missing session after extension reload rejects the old reference with an explicit expired message", async () => {
    const record = pendingRecord();
    const sessionBeforeReload = { [REFERENCE]: record };
    const sessionAfterReload = {}; // chrome.storage.session is cleared on extension reload.
    assert.equal(Object.hasOwn(sessionBeforeReload, REFERENCE), true);
    assert.deepEqual(pruneCheckBeforeRecords(sessionAfterReload, NOW), {});
    assert.equal(isCheckBeforeRecordValid(sessionAfterReload[REFERENCE], 7, REFERENCE, NOW), false);
    assert.match(CHECK_BEFORE_EXPIRED_MESSAGE, /destination was not verified or opened/i);
    assert.match(CHECK_BEFORE_EXPIRED_MESSAGE, /submit it again from the popup/i);
    const { readFile } = await import("node:fs/promises");
    const source = await readFile(new URL("../background.js", import.meta.url), "utf8");
    assert.match(source, /if \(!record\) return \{ success: false, retryable: false, error: CHECK_BEFORE_EXPIRED_MESSAGE \}/);
});

test("deferred allowed result cannot navigate after reload clears its session state", async () => {
    const captured = transitionCheckBefore(pendingRecord(), "start", NOW);
    let releaseResponse;
    const deferred = new Promise(resolve => { releaseResponse = resolve; });
    const resultPromise = deferred.then(() => ({ allowed: true }));
    const sessionAfterReload = {};
    releaseResponse();
    const result = await resultPromise;
    assert.equal(result.allowed, true);
    const current = sessionAfterReload[REFERENCE];
    assert.equal(isCheckBeforeAssessmentCurrent(current, captured, 7, REFERENCE, NOW), false);
    const proceeding = transitionCheckBefore(transitionCheckBefore(captured, "allowed", NOW), "proceed", NOW);
    assert.equal(canIssueCheckBeforeNavigation(current, proceeding, {
        tabId: 7, reference: REFERENCE, gateUrl: GATE, currentTabUrl: GATE, navigationCurrent: true
    }, NOW), false);
});

test("service-worker restart turns an interrupted checking state into UNKNOWN and allows explicit retry", async () => {
    const checking = transitionCheckBefore(pendingRecord(), "start", NOW);
    const afterRestart = transitionCheckBefore(checking, "interrupted", NOW);
    assert.equal(afterRestart.status, "unknown");
    assert.equal(transitionCheckBefore(afterRestart, "start", NOW).status, "checking");
    const { readFile } = await import("node:fs/promises");
    const source = await readFile(new URL("../background.js", import.meta.url), "utf8");
    assert.match(source, /record = transitionCheckBefore\(record, "interrupted"\)/);
});

test("synchronous reference claim deduplicates concurrent starts to one backend request", async () => {
    const claims = createCheckBeforeStartClaims();
    let backendRequests = 0;
    let resolveBackend;
    const backend = new Promise(resolve => { resolveBackend = resolve; });
    const start = async () => {
        if (!claims.claim(REFERENCE)) return "already-checking";
        backendRequests += 1;
        try { return await backend; }
        finally { claims.release(REFERENCE); }
    };
    const first = start();
    const second = await start();
    assert.equal(second, "already-checking");
    assert.equal(backendRequests, 1);
    resolveBackend("unknown");
    assert.equal(await first, "unknown");
    assert.equal(claims.has(REFERENCE), false);
});

test("background claims START_CHECK_BEFORE before its first asynchronous operation", async () => {
    const { readFile } = await import("node:fs/promises");
    const source = await readFile(new URL("../background.js", import.meta.url), "utf8");
    const start = source.slice(source.indexOf("async function startCheckBefore("), source.indexOf("async function runCheckBeforeStart("));
    assert.ok(start.indexOf("checkBeforeStartClaims.claim(reference)") >= 0);
    assert.ok(start.indexOf("checkBeforeStartClaims.claim(reference)") < start.indexOf("await runCheckBeforeStart"));
});

test("duplicate completion cannot claim the same reference or issue duplicate navigation", async () => {
    const claims = createCheckBeforeStartClaims();
    assert.equal(claims.claim(REFERENCE), true);
    assert.equal(claims.claim(REFERENCE), false);
    let navigationUpdates = 0;
    if (claims.has(REFERENCE)) navigationUpdates += 1;
    assert.equal(navigationUpdates, 1);
    claims.release(REFERENCE);
    const claimedForNavigation = { ...pendingRecord(), status: "proceeding", navigationClaimed: true };
    const interruptedAfterRestart = transitionCheckBefore(claimedForNavigation, "unknown", NOW);
    assert.equal(interruptedAfterRestart.status, "unknown");
    assert.equal(interruptedAfterRestart.navigationClaimed, true);
    assert.equal(navigationUpdates, 1);
    const { readFile } = await import("node:fs/promises");
    const source = await readFile(new URL("../background.js", import.meta.url), "utf8");
    assert.match(source, /record\.status === "proceeding" && record\.navigationClaimed === true/);
});

test("UNKNOWN can be retried and retry clears a prior navigation claim", () => {
    const unknown = { ...pendingRecord(), status: "unknown", navigationClaimed: true };
    const retry = transitionCheckBefore(unknown, "start", NOW);
    assert.equal(retry.status, "checking");
    assert.equal(Object.hasOwn(retry, "navigationClaimed"), false);
});

test("navigation authorization requires matching tab, reference, target, expiry, gate URL, and token", () => {
    const checking = transitionCheckBefore(pendingRecord(), "start", NOW);
    const allowed = transitionCheckBefore(checking, "allowed", NOW);
    const proceeding = { ...transitionCheckBefore(allowed, "proceed", NOW), navigationClaimed: true };
    const validContext = { tabId: 7, reference: REFERENCE, gateUrl: GATE, currentTabUrl: GATE, navigationCurrent: true };
    assert.equal(canIssueCheckBeforeNavigation(proceeding, proceeding, validContext, NOW), true);
    assert.equal(canIssueCheckBeforeNavigation(proceeding, proceeding, { ...validContext, tabId: 8 }, NOW), false);
    assert.equal(canIssueCheckBeforeNavigation(proceeding, proceeding, { ...validContext, reference: OTHER_REFERENCE }, NOW), false);
    assert.equal(canIssueCheckBeforeNavigation(proceeding, proceeding, { ...validContext, currentTabUrl: "https://example.org/" }, NOW), false);
    assert.equal(canIssueCheckBeforeNavigation(proceeding, proceeding, { ...validContext, navigationCurrent: false }, NOW), false);
    assert.equal(canIssueCheckBeforeNavigation(proceeding, proceeding, validContext, NOW + CHECK_BEFORE_TTL_MS), false);
    assert.equal(canIssueCheckBeforeNavigation(proceeding, { ...proceeding, targetUrl: "https://other.example/" }, validContext, NOW), false);
});

test("expired, malformed, and cross-tab records cannot be recovered", () => {
    const record = pendingRecord();
    assert.equal(isCheckBeforeRecordValid(record, 8, REFERENCE, NOW), false);
    assert.equal(isCheckBeforeRecordValid(record, 7, OTHER_REFERENCE, NOW), false);
    assert.equal(isCheckBeforeRecordValid(record, 7, REFERENCE, NOW + CHECK_BEFORE_TTL_MS), false);
    assert.deepEqual(pruneCheckBeforeRecords({ [REFERENCE]: record }, NOW + CHECK_BEFORE_TTL_MS), {});
});

test("result classifier fails closed for missing, malformed, and uncertain backend responses", () => {
    assert.equal(classifyCheckBeforeResult(null), "unknown");
    assert.equal(classifyCheckBeforeResult({ allowed: false, risk_level: "MEDIUM", risk_points: 2 }), "unknown");
    assert.equal(classifyCheckBeforeResult({ allowed: true }), "allowed");
});

test("proceed completion is exact-URL and tab-scoped", () => {
    const record = { ...pendingRecord(), status: "proceeding" };
    assert.deepEqual(consumeCheckBeforeProceed(record, 7, DESTINATION, NOW), { consumed: true, clear: true });
    assert.equal(consumeCheckBeforeProceed(record, 8, DESTINATION, NOW).consumed, false);
    assert.equal(consumeCheckBeforeProceed(record, 7, "https://other.example/", NOW).consumed, false);
});

test("tab removal and record deletion preserve unrelated sessions", () => {
    const second = pendingRecord("https://other.example/", OTHER_REFERENCE, 8);
    const records = { [REFERENCE]: pendingRecord(), [OTHER_REFERENCE]: second };
    assert.deepEqual(Object.keys(removeCheckBeforeRecordsForTab(records, 7)), [OTHER_REFERENCE]);
    const removed = removeCheckBeforeRecord(records, REFERENCE, 7);
    assert.equal(removed.removed.reference, REFERENCE);
    assert.deepEqual(Object.keys(removed.records), [OTHER_REFERENCE]);
});
