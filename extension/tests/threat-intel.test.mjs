import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
    classifyDestination,
    createBlockingRules,
    createDomainThreatRecord,
    createDeveloperTestRule,
    createRequestCoordinator,
    createTabBypassRule,
    createThreatRecord,
    normalizeThreatUrl,
    ONE_TIME_BYPASS_TTL_MS,
    pruneThreats,
    pruneOneTimeBypasses,
    THREAT_TTL_MS,
    ruleMatchesUrl
} from "../threat-intel.mjs";

const strongThreat = {
    allowed: false,
    risk_level: "HIGH",
    risk_points: 8,
    phishing_probability: 0.98,
    reasons: ["External credential form", "Very high phishing probability"]
};

test("URL normalization only accepts credential-free HTTP(S) and ignores fragments", () => {
    assert.equal(normalizeThreatUrl("https://Example.com/path#section"), "https://example.com/path");
    assert.equal(normalizeThreatUrl("javascript:alert(1)"), null);
    assert.equal(normalizeThreatUrl("https://user:pass@example.com/"), null);
});

test("trusted loopback policy canonicalizes loopback hosts without trusting lookalikes", async () => {
    const loopbacks = [
        "http://127.0.0.1:8000/docs",
        "http://127.23.4.5:8000/docs",
        "http://127.1:8000/docs",
        "http://2130706433:8000/docs",
        "http://0x7f000001:8000/docs",
        "http://localhost:8000/docs",
        "http://api.localhost:8000/docs",
        "http://[::1]:8000/docs",
        "http://[0:0:0:0:0:0:0:1]:8000/docs",
        "http://[::ffff:7f00:1]:8000/docs"
    ];
    for (const url of loopbacks) assert.equal(classifyDestination(url), "loopback", url);

    assert.equal(classifyDestination("https://localhost.attacker.com/login"), "public");
    assert.equal(classifyDestination("http://user@localhost:8000/docs"), "invalid");
    assert.equal(classifyDestination("http://localhost..:8000/docs"), "invalid");
    assert.equal(classifyDestination("http://localhost:99999/docs"), "invalid");
    assert.equal(classifyDestination("http://[::1:8000/docs"), "invalid");

    const staticRules = JSON.parse(await readFile(new URL("../loopback-allow-rules.json", import.meta.url), "utf8"));
    const matches = url => staticRules.some(rule => new RegExp(rule.condition.regexFilter).test(new URL(url).href));
    for (const url of loopbacks) assert.equal(matches(url), true, `expected static DNR exemption: ${url}`);
    for (const url of [
        "https://localhost.attacker.com/",
        "http://8.8.8.8/",
        "http://192.168.1.1/",
        "http://169.254.1.1/"
    ]) assert.equal(matches(url), false, `must not exempt ${url}`);
});

test("public and private network destinations stay distinct from loopback", () => {
    assert.equal(classifyDestination("https://8.8.8.8/dns"), "public");
    assert.equal(classifyDestination("http://10.0.0.4/admin"), "private-network");
    assert.equal(classifyDestination("http://172.20.0.8/"), "private-network");
    assert.equal(classifyDestination("http://192.168.1.1/"), "private-network");
    assert.equal(classifyDestination("http://169.254.10.2/"), "private-network");
    assert.equal(classifyDestination("http://[fc00::1]/"), "private-network");
    assert.equal(classifyDestination("http://[fe80::1]/"), "private-network");
    assert.equal(classifyDestination("http://256.256.256.256/"), "invalid");
});

test("legacy loopback threats are removed while unrelated entries remain", () => {
    const oldLocalhost = createThreatRecord("http://127.0.0.1:8000/docs", strongThreat);
    const oldLocalhostName = createThreatRecord("http://localhost:8000/docs", strongThreat);
    const unrelated = createThreatRecord("https://evil.example/login", strongThreat);
    assert.equal(oldLocalhost, null);
    assert.equal(oldLocalhostName, null);
    const seededCache = {
        "http://127.0.0.1:8000/docs": { url: "http://127.0.0.1:8000/docs", kind: "url", expires_at: Date.now() + THREAT_TTL_MS },
        "http://localhost:8000/docs": { url: "http://localhost:8000/docs", kind: "url", expires_at: Date.now() + THREAT_TTL_MS },
        "api.localhost": { url: "api.localhost", kind: "domain", expires_at: Date.now() + THREAT_TTL_MS },
        [unrelated.url]: unrelated
    };
    const pruned = pruneThreats(seededCache);
    assert.deepEqual(Object.keys(pruned), [unrelated.url]);
    const rules = createBlockingRules(seededCache);
    assert.equal(rules.length, 1);
    assert.equal(ruleMatchesUrl(rules[0], unrelated.url), true);
});

test("confirmed malicious URL produces an exact main-frame redirect rule", () => {
    const now = Date.now();
    const record = createThreatRecord("https://evil.example/login", strongThreat, now);
    const rules = createBlockingRules({ [record.url]: record });
    assert.equal(rules.length, 1);
    assert.equal(rules[0].condition.resourceTypes[0], "main_frame");
    assert.match(rules[0].condition.regexFilter, /evil\\\.example/);
    assert.equal(ruleMatchesUrl(rules[0], "https://evil.example/login"), true);
    assert.equal(ruleMatchesUrl(rules[0], "https://evil.example/login/other"), false);
    assert.equal(ruleMatchesUrl(rules[0], "https://evil.example/Login"), false);
    assert.match(rules[0].action.redirect.url, /^chrome-extension:\/\/unit\.test\/blocked\/blocked\.html\?ruleId=/);
    assert.equal(record.expires_at, now + THREAT_TTL_MS);
});

test("developer DNR test rule is exact, tab-scoped, and restricted to reserved .invalid hosts", () => {
    const target = "https://account-login.invalid/signin?token=fixture";
    const rule = createDeveloperTestRule(90001, 42, target, "chrome-extension://unit.test/blocked/blocked.html?diagnosticTest=abc");
    assert.equal(rule.action.redirect.url, "chrome-extension://unit.test/blocked/blocked.html?diagnosticTest=abc");
    assert.deepEqual(rule.condition.resourceTypes, ["main_frame"]);
    assert.deepEqual(rule.condition.tabIds, [42]);
    assert.equal(ruleMatchesUrl(rule, target), true);
    assert.equal(ruleMatchesUrl(rule, `${target}&other=1`), false);
    assert.equal(createDeveloperTestRule(90002, 42, "https://example.com/", "chrome-extension://unit.test/blocked/blocked.html"), null);
    assert.equal(createDeveloperTestRule(90002, 42, "https://attacker.invalid.example/", "chrome-extension://unit.test/blocked/blocked.html"), null);
});

test("legitimate and uncertain model results never create blocking entries", () => {
    assert.equal(createThreatRecord("https://bank.example/", {
        ...strongThreat, allowed: true, risk_level: "LOW", risk_points: 0, phishing_probability: 0.02
    }), null);
    assert.equal(createThreatRecord("https://maybe.example/", {
        ...strongThreat, risk_level: "MEDIUM", risk_points: 3, phishing_probability: 0.72
    }), null);
    assert.equal(createThreatRecord("https://maybe.example/", {
        ...strongThreat, phishing_probability: 0.94
    }), null);
    assert.equal(createThreatRecord("https://maybe.example/", {
        ...strongThreat, error: true
    }), null);
});

test("expired cache entries are removed and do not produce rules", () => {
    const expired = createThreatRecord("https://old.example/a", strongThreat, 1000);
    const active = createThreatRecord("https://fresh.example/a", strongThreat, 5000);
    const pruned = pruneThreats({ [expired.url]: expired, [active.url]: active }, 2000 + THREAT_TTL_MS);
    assert.deepEqual(Object.keys(pruned), [active.url]);
    assert.equal(createBlockingRules({ [expired.url]: expired }, 2000 + THREAT_TTL_MS).length, 0);
});

test("rule IDs remain unique and domain-wide rules require explicit strong confirmation", () => {
    const records = ["https://one.example/a", "https://two.example/b"].map(url => createThreatRecord(url, strongThreat));
    const rules = createBlockingRules(Object.fromEntries(records.map(record => [record.url, record])));
    assert.equal(new Set(rules.map(rule => rule.id)).size, 2);
    assert.equal(createDomainThreatRecord("example.com", { confirmed: true, confidence: 0.8, risk_points: 9 }), null);
    const domain = createDomainThreatRecord("example.com", { confirmed: true, confidence: 0.999, risk_points: 9 });
    const domainRule = createBlockingRules({ [domain.url]: domain })[0];
    assert.match(domainRule.condition.regexFilter, /example\\\.com/);
    assert.deepEqual(domainRule.condition.resourceTypes, ["main_frame"]);
    assert.equal(ruleMatchesUrl(domainRule, "https://sub.example.com/"), true);
    assert.equal(ruleMatchesUrl(domainRule, "https://example.com.attacker.test/"), false);
    const bypass = createTabBypassRule(50001, 42, "https://evil.example/login");
    assert.deepEqual(bypass.condition.tabIds, [42]);
    assert.deepEqual(bypass.condition.resourceTypes, ["main_frame"]);
    assert.equal(bypass.action.type, "allow");
});

test("one-time bypass is exact, tab-scoped, and its DNR allow rule is added before persistence and navigation", async () => {
    const fs = await import("node:fs/promises");
    const tabId = 4242;
    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const normalized = normalizeThreatUrl(target);
    const allowRule = createTabBypassRule(50001, tabId, target);
    assert.deepEqual(allowRule.condition.tabIds, [4242]);
    assert.deepEqual(allowRule.condition.resourceTypes, ["main_frame"]);
    assert.equal(allowRule.action.type, "allow");
    assert.equal(ruleMatchesUrl(allowRule, normalized), true);
    assert.equal(ruleMatchesUrl(allowRule, `${normalized}/different`), false);
    assert.deepEqual(createTabBypassRule(50002, 4243, target).condition.tabIds, [4243]);

    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const allowOnce = source.slice(source.indexOf("async function allowOnce("), source.indexOf("// Handle the Continue Anyway button"));
    const addRule = allowOnce.indexOf("updateSessionRules({ addRules: [bypassRule] })");
    const persist = allowOnce.indexOf("latest[String(tabId)] = { url: normalized, ruleId: nextRuleId, expiresAt, status: \"pending\", correlationId }");
    const navigate = allowOnce.indexOf("chrome.tabs.update(tabId, { url: normalized })");
    assert.ok(addRule >= 0 && addRule < persist && persist < navigate);
    assert.match(allowOnce, /expiresAt = Date\.now\(\) \+ ONE_TIME_BYPASS_TTL_MS/);
    const acknowledged = allowOnce.indexOf("getSessionRules()).find(rule => rule.id === nextRuleId)");
    assert.ok(addRule < acknowledged && acknowledged < navigate, "Chrome session-rule read-back must precede navigation");
    assert.match(allowOnce, /getDynamicRules\(\)/);
    assert.match(allowOnce, /cachedRule\.priority/);
});

test("cached redirect and exact tab-scoped allow rules compare safely for tab 4242", () => {
    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const normalized = normalizeThreatUrl(target);
    const record = createThreatRecord(target, strongThreat);
    const cached = createBlockingRules({ [record.url]: record })[0];
    cached.id = 48395; // The reported live rule ID; policy properties are generated by the production factory.
    const allow = createTabBypassRule(50001, 4242, target);

    assert.equal(cached.priority, 100);
    assert.equal(cached.action.type, "redirect");
    assert.deepEqual(cached.condition.resourceTypes, ["main_frame"]);
    assert.equal(Object.hasOwn(cached.condition, "tabIds"), false);
    assert.equal(ruleMatchesUrl(cached, normalized), true);
    assert.equal(allow.priority, 200);
    assert.equal(allow.action.type, "allow");
    assert.deepEqual(allow.condition.resourceTypes, ["main_frame"]);
    assert.deepEqual(allow.condition.tabIds, [4242]);
    assert.equal(allow.condition.regexFilter, cached.condition.regexFilter);
    assert.equal(ruleMatchesUrl(allow, normalized), true);
    assert.ok(allow.priority > cached.priority);

    assert.equal(ruleMatchesUrl(cached, normalized), true, "another tab remains matched by cached redirect");
    assert.equal(allow.condition.tabIds.includes(4243), false);
    assert.equal(ruleMatchesUrl(allow, `${normalized}/other`), false);
    assert.equal(ruleMatchesUrl(cached, `${normalized}/other`), false);
    assert.equal(ruleMatchesUrl(cached, normalized), true, "after one-time rule removal, a later visit remains cached-threat protected");
});

test("duplicate exact in-flight navigation preserves one consumed bypass; new targets and committed reloads do not", () => {
    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const firstToken = coordinator.begin(4242, target);
    assert.equal(coordinator.markBypassAccepted(4242, target, firstToken), true);
    assert.equal(coordinator.isBypassNavigationInFlight(4242, target), true);

    const duplicateToken = coordinator.begin(4242, target);
    assert.notEqual(duplicateToken, firstToken);
    assert.equal(coordinator.continueBypassNavigation(4242, target, duplicateToken), true);
    assert.equal(coordinator.isBypassAccepted(4242, target, duplicateToken), true);
    assert.equal(coordinator.isBypassNavigationInFlight(4243, target), false);
    assert.equal(coordinator.isBypassNavigationInFlight(4242, `${target}/else`), false);

    assert.equal(coordinator.associateBypassDocument(4242, target, "accepted-doc"), true);
    assert.equal(coordinator.isBypassNavigationInFlight(4242, target), false);
    const reloadToken = coordinator.begin(4242, target);
    assert.equal(coordinator.isBypassNavigationInFlight(4242, target), false);
    coordinator.clearBypassAccepted(4242);
    assert.equal(coordinator.isBypassAccepted(4242, target, reloadToken), false);
});

test("bypass correlation stays tab-scoped across duplicate events and is not inherited by a second tab", () => {
    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const firstToken = coordinator.begin(1724157152, target);
    coordinator.markBypassAccepted(1724157152, target, firstToken, {
        correlationId: "8a11bb22-cc33-4dd4-8ee5-ff6677889900", ruleId: 50000, expiresAt: Date.now() + 30_000
    });
    const duplicateToken = coordinator.begin(1724157152, target);
    assert.equal(coordinator.continueBypassNavigation(1724157152, target, duplicateToken), true);
    assert.equal(coordinator.bypassAcceptanceFor(1724157152, target)?.correlationId, "8a11bb22-cc33-4dd4-8ee5-ff6677889900");
    assert.equal(coordinator.bypassAcceptanceFor(1724157155, target), null);
    assert.equal(coordinator.isBypassNavigationInFlight(1724157155, target), false);
    const secondTabToken = coordinator.begin(1724157155, target);
    assert.equal(coordinator.isBypassAccepted(1724157155, target, secondTabToken), false);
});

test("lifecycle trace covers commit, error, duplicate suppression and independent second-tab navigation", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    assert.match(source, /event_stage: "tabs_update_called", result: "requested"/);
    assert.match(source, /event_stage: "tabs_update_returned", result: "resolved"/);
    assert.match(source, /event_stage: "on_before_navigate_received"/);
    assert.match(source, /eventStage: "allow_rule_status_on_duplicate"/);
    assert.match(source, /event_stage: "on_committed_received"/);
    assert.match(source, /chrome\.webNavigation\.onErrorOccurred\.addListener/);
    assert.match(source, /event_stage: "on_error_occurred_received"/);
    assert.match(source, /"accepted_document_marker_created"/);
    assert.match(source, /event_stage: "accepted_document_marker_cleared"/);
    assert.match(source, /"cached_threat_redirect_attempted"/);

    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const tabAFirst = coordinator.begin(1724157152, target);
    coordinator.markBypassAccepted(1724157152, target, tabAFirst, { correlationId: "8a11bb22-cc33-4dd4-8ee5-ff6677889900", ruleId: 50000 });
    const tabADuplicate = coordinator.begin(1724157152, target);
    assert.equal(coordinator.continueBypassNavigation(1724157152, target, tabADuplicate), true);
    assert.equal(coordinator.associateBypassDocument(1724157152, target, "accepted-document"), true);
    assert.equal(coordinator.isBypassNavigationInFlight(1724157152, target), false);

    const tabBGeneration = coordinator.begin(1724157155, target);
    assert.equal(coordinator.bypassAcceptanceFor(1724157155, target), null);
    assert.equal(coordinator.isBypassAccepted(1724157155, target, tabBGeneration), false);
    assert.equal(coordinator.isBypassAccepted(1724157152, target, tabADuplicate, "accepted-document"), true);
});

test("allow rule remains installed until its matching main-frame event consumes it", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const allowOnce = source.slice(source.indexOf("async function allowOnce("), source.indexOf("// Handle the Continue Anyway button"));
    const consume = source.slice(source.indexOf("async function consumeOneTimeBypass("), source.indexOf("async function expireOneTimeBypass("));
    const navigation = source.slice(source.indexOf("chrome.webNavigation.onBeforeNavigate.addListener"), source.indexOf("PAGE-LEVEL ANALYSIS MESSAGES"));
    assert.ok(allowOnce.indexOf("getSessionRules()).find(rule => rule.id === bypassRuleId") < allowOnce.indexOf("chrome.tabs.update(tabId, { url: normalized })"));
    assert.ok(navigation.indexOf("const userAllowed = await consumeOneTimeBypass(tabId, url)") >= 0);
    assert.ok(consume.indexOf("navigation.markBypassAccepted") < consume.indexOf("removeBypassRule(bypass.ruleId"));
    assert.ok(consume.indexOf("persistAcceptedBypassDocument") < consume.indexOf("removeBypassRule(bypass.ruleId"));
});

test("accepted in-flight continuation expires and cannot keep a later navigation authorized", () => {
    const originalNow = Date.now;
    let now = 100_000;
    Date.now = () => now;
    try {
        const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
        const coordinator = createRequestCoordinator();
        const token = coordinator.begin(4242, target);
        coordinator.markBypassAccepted(4242, target, token);
        now += 15_001;
        assert.equal(coordinator.isBypassNavigationInFlight(4242, target), false);
        const laterToken = coordinator.begin(4242, target);
        assert.equal(coordinator.continueBypassNavigation(4242, target, laterToken), false);
    } finally {
        Date.now = originalNow;
    }
});

test("main-frame generation advances synchronously before restart-state lookup", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const mainNavigation = source.slice(source.indexOf("chrome.webNavigation.onBeforeNavigate.addListener"), source.indexOf("PAGE-LEVEL ANALYSIS MESSAGES"));
    const begin = mainNavigation.indexOf("const navigationToken = navigation.begin(tabId, url)");
    const storageRead = mainNavigation.indexOf("await hasStoredBypassNavigationInFlight(tabId, url)");
    const staleGuard = mainNavigation.indexOf("if (!navigation.isCurrent(tabId, url, navigationToken)) return", storageRead);
    assert.ok(begin >= 0 && begin < storageRead && storageRead < staleGuard);
    assert.match(mainNavigation, /navigation\.clearBypassAccepted\(tabId\)/);
});

test("repeated confirmation is serialized, rejects an active second grant, and navigates once", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const allowOnce = source.slice(source.indexOf("async function allowOnce("), source.indexOf("// Handle the Continue Anyway button"));
    assert.match(allowOnce, /serializeBypassMutation\(async \(\) =>/);
    assert.match(allowOnce, /A one-time bypass is already active for this tab\./);
    assert.equal((allowOnce.match(/chrome\.tabs\.update\(tabId, \{ url: normalized \}\)/g) || []).length, 1);
});

test("main-frame navigation is the sole bypass consumer and wins the page-analysis race", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const pageMarker = source.indexOf("PAGE-LEVEL ANALYSIS MESSAGES");
    const cleanupMarker = source.indexOf("CLEAN UP WHEN A TAB CLOSES");
    const pageHandler = source.slice(source.indexOf("chrome.runtime.onMessage.addListener", pageMarker), cleanupMarker);
    const mainNavigation = source.slice(source.indexOf("chrome.webNavigation.onBeforeNavigate.addListener"), pageMarker);
    assert.doesNotMatch(pageHandler, /consumeOneTimeBypass\(/);
    assert.equal((mainNavigation.match(/consumeOneTimeBypass\(/g) || []).length, 1);
    assert.match(pageHandler, /isBypassProtectedDocument\(tabId, url, navigationToken, sender\.documentId\)/);

    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const navToken = coordinator.begin(4242, target);
    const pending = { active: true };
    let bypassConsumptions = 0;
    const consumeInMainFrame = async () => {
        await Promise.resolve();
        if (!pending.active) return false;
        pending.active = false;
        bypassConsumptions += 1;
        return coordinator.markBypassAccepted(4242, target, navToken);
    };
    const pageAnalysis = async () => {
        const pendingAtStart = pending.active;
        await Promise.resolve();
        const protectedAfterResponse = pendingAtStart || coordinator.isBypassAccepted(4242, target, navToken);
        return protectedAfterResponse ? "suppressed" : "warn";
    };
    const [consumed, pageDecision] = await Promise.all([consumeInMainFrame(), pageAnalysis()]);
    assert.equal(consumed, true);
    assert.equal(pageDecision, "suppressed");
    assert.equal(bypassConsumptions, 1);
});

test("same-document history and fragment generations preserve accepted-document protection", () => {
    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const acceptedToken = coordinator.begin(4242, target);
    assert.equal(coordinator.markBypassAccepted(4242, target, acceptedToken), true);
    assert.equal(coordinator.associateBypassDocument(4242, target, "document-accepted"), true);

    const historyToken = coordinator.begin(4242, target);
    assert.notEqual(historyToken, acceptedToken);
    assert.equal(coordinator.isBypassAccepted(4242, target, historyToken, "document-accepted"), true);
    assert.equal(coordinator.isBypassAccepted(4242, target, historyToken, "another-document"), false);
});

test("delayed HIGH page analysis rechecks accepted document before showing a warning", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const pageMarker = source.indexOf("PAGE-LEVEL ANALYSIS MESSAGES");
    const cleanupMarker = source.indexOf("CLEAN UP WHEN A TAB CLOSES");
    const pageHandler = source.slice(source.indexOf("chrome.runtime.onMessage.addListener", pageMarker), cleanupMarker);
    const postResponseGuard = pageHandler.indexOf("if (await isBypassProtectedDocument(tabId, url, navigationToken, sender.documentId)) return;");
    const highDecision = pageHandler.indexOf("if (isConfirmedThreat(result))");
    assert.ok(postResponseGuard >= 0 && postResponseGuard < highDecision);
    const beforeRedirectGuard = pageHandler.lastIndexOf("if (await isBypassProtectedDocument(tabId, url, navigationToken, sender.documentId)) return;");
    assert.ok(beforeRedirectGuard > pageHandler.indexOf("await addThreat(url, result)") && beforeRedirectGuard < pageHandler.indexOf("await showThreatPage(tabId, url, threat.rule_id, navigationToken, undefined, \"page_analysis\")"));

    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const originalToken = coordinator.begin(4242, target);
    coordinator.markBypassAccepted(4242, target, originalToken);
    coordinator.associateBypassDocument(4242, target, "accepted-document");
    const historyToken = coordinator.begin(4242, target);
    const delayedHighResponse = { allowed: false, risk_level: "HIGH", risk_points: 8, phishing_probability: 0.99 };
    let warnings = 0;
    if (delayedHighResponse.risk_level === "HIGH" &&
        !coordinator.isBypassAccepted(4242, target, historyToken, "accepted-document")) warnings += 1;
    assert.equal(warnings, 0);
});

test("new destinations and reloads clear accepted bypass protection without affecting another tab", async () => {
    const target = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const coordinator = createRequestCoordinator();
    const token = coordinator.begin(4242, target);
    coordinator.markBypassAccepted(4242, target, token);
    coordinator.associateBypassDocument(4242, target, "document-accepted");
    assert.equal(coordinator.isBypassAccepted(4243, target, token, "document-accepted"), false);

    const otherUrl = "https://example.com/";
    coordinator.clearBypassAccepted(4242);
    const otherToken = coordinator.begin(4242, otherUrl);
    assert.equal(coordinator.isBypassAccepted(4242, otherUrl, otherToken, "new-document"), false);

    const reloadToken = coordinator.begin(4242, target);
    coordinator.clearBypassAccepted(4242);
    assert.equal(coordinator.isBypassAccepted(4242, target, reloadToken, "reloaded-document"), false);
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const mainNavigation = source.slice(source.indexOf("chrome.webNavigation.onBeforeNavigate.addListener"), source.indexOf("PAGE-LEVEL ANALYSIS MESSAGES"));
    assert.match(mainNavigation, /navigation\.clearBypassAccepted\(tabId\)/);
    assert.match(mainNavigation, /clearStoredAcceptedBypassDocument\(tabId,/);
    const tabCleanup = source.slice(source.indexOf("chrome.tabs.onRemoved.addListener"));
    assert.match(tabCleanup, /navigation\.clear\(tabId\)/);
});

test("unused one-time bypass expiry identifies the associated DNR rule for cleanup", () => {
    const now = 100_000;
    const live = { url: "https://secure-login-verify.account-check.invalid/verify/account/password/update", ruleId: 50001, expiresAt: now + ONE_TIME_BYPASS_TTL_MS, status: "pending" };
    const expired = { ...live, ruleId: 50002, expiresAt: now };
    const result = pruneOneTimeBypasses({ "4242": live, "4243": expired }, now);
    assert.deepEqual(Object.keys(result.active), ["4242"]);
    assert.deepEqual(result.expiredRuleIds, [50002]);
});

test("expiry alarm removes the tab-scoped session allow rule and stale bypass state", async () => {
    const fs = await import("node:fs/promises");
    const source = await fs.readFile(new URL("../background.js", import.meta.url), "utf8");
    const expire = source.slice(source.indexOf("async function expireOneTimeBypass("), source.indexOf("async function restoreOneTimeBypasses("));
    assert.ok(expire.indexOf("removeBypassRule(bypass.ruleId)") < expire.indexOf("chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses })"));
    assert.match(source, /alarm\.name\.startsWith\(BYPASS_EXPIRY_ALARM_PREFIX\)/);
    assert.match(source, /expireOneTimeBypass\(tabId\)/);
    const remove = source.slice(source.indexOf("async function removeBypassRule("), source.indexOf("async function consumeOneTimeBypass("));
    assert.match(remove, /updateSessionRules\(\{ removeRuleIds: \[ruleId\] \}\)/);
    assert.doesNotMatch(remove, /updateDynamicRules/);
});

test("duplicate URL checks share one request and stale tab responses are detectable", async () => {
    const coordinator = createRequestCoordinator();
    let requests = 0;
    const operation = () => coordinator.dedupe("https://same.example/", async () => {
        requests += 1;
        await new Promise(resolve => setTimeout(resolve, 10));
        return { allowed: true };
    });
    const [first, second] = await Promise.all([operation(), operation()]);
    assert.equal(requests, 1);
    assert.deepEqual(first, second);

    coordinator.begin(1, "https://first.example/");
    const firstToken = coordinator.tokenFor(1, "https://first.example/");
    coordinator.begin(1, "https://second.example/");
    assert.equal(coordinator.isCurrent(1, "https://first.example/"), false);
    assert.equal(coordinator.isCurrent(1, "https://second.example/"), true);
    const sameUrlOldToken = coordinator.begin(1, "https://second.example/");
    const currentToken = coordinator.begin(1, "https://second.example/");
    assert.equal(coordinator.isCurrent(1, "https://second.example/", sameUrlOldToken), false);
    assert.equal(coordinator.isCurrent(1, "https://second.example/", currentToken), true);
    coordinator.begin(2, "https://other-tab.example/");
    assert.equal(coordinator.isCurrent(2, "https://other-tab.example/"), true);
    assert.equal(coordinator.isCurrent(1, "https://second.example/", firstToken), false);
    coordinator.clear(1);
    assert.equal(coordinator.isCurrent(1, "https://second.example/"), false);
});

test("confirmed assessment may redirect the same failed navigation once, but never a newer navigation", () => {
    const coordinator = createRequestCoordinator();
    const assessedUrl = "https://secure-login-verify.account-check.invalid/verify/account/password/update";
    const firstToken = coordinator.begin(7, assessedUrl);

    // Chrome can expose chrome-error://chromewebdata/ as the tab's current
    // URL after DNS failure. The assessment remains tied to its original
    // webNavigation URL and generation, so that display URL is not the gate.
    assert.equal(coordinator.claimRedirect(7, assessedUrl, firstToken), true);
    assert.equal(coordinator.claimRedirect(7, assessedUrl, firstToken), false);

    const nextToken = coordinator.begin(7, "https://example.com/");
    assert.equal(coordinator.claimRedirect(7, assessedUrl, firstToken), false);
    assert.equal(coordinator.claimRedirect(7, "https://example.com/", nextToken), true);

    // The extension warning is a new navigation and invalidates the old
    // claim; it cannot trigger another redirect loop for the assessed URL.
    const warningToken = coordinator.begin(7, "chrome-extension://unit.test/blocked/blocked.html?ruleId=123");
    assert.equal(coordinator.claimRedirect(7, assessedUrl, firstToken), false);
    assert.equal(coordinator.claimRedirect(7, "chrome-extension://unit.test/blocked/blocked.html?ruleId=123", warningToken), true);
});

test("persisted confirmed threat may retain only a validated scan reference", () => {
    const reference = "R".repeat(43);
    const linked = createThreatRecord("https://evil.example/login", { ...strongThreat, scan_reference: reference });
    assert.equal(linked.scan_reference, reference);
    const untrusted = createThreatRecord("https://other.example/login", { ...strongThreat, scan_reference: "bad reference" });
    assert.equal(Object.hasOwn(untrusted, "scan_reference"), false);
});
