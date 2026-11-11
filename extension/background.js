import { checkURL, analyzePageSignals, reportSecurityOutcome, syncThreatCache, getThreatCacheEntryId } from "./api.js";
import { getExtensionSession, loginExtensionAccount, logoutExtensionAccount } from "./auth.mjs";
import diagnostic from "./diagnostics.mjs";
import { hasSensitiveUrlData, sanitizeUrlForAnalysis, sanitizeUrlForDisplay } from "./url-privacy.mjs";
import {
    CHECK_BEFORE_KEY,
    CHECK_BEFORE_EXPIRED_MESSAGE,
    canIssueCheckBeforeNavigation,
    classifyCheckBeforeResult,
    consumeCheckBeforeProceed,
    createCheckBeforeStartClaims,
    createCheckBeforeRecord,
    isCheckBeforeRecordValid,
    isCheckBeforeAssessmentCurrent,
    getCheckBeforeDisplayUrl,
    normalizeCheckBeforeTarget,
    pruneCheckBeforeRecords,
    removeCheckBeforeRecord,
    removeCheckBeforeRecordsForTab,
    transitionCheckBefore
} from "./check-before.mjs";
import {
    THREAT_CACHE_KEY,
    THREAT_RULE_START,
    THREAT_RULE_END,
    ONE_TIME_BYPASS_TTL_MS,
    createBlockingRules,
    createRequestCoordinator,
    createThreatRecord,
    isConfirmedThreat,
    createDomainThreatRecord,
    createTabBypassRule,
    createDeveloperTestRule,
    ruleMatchesUrl,
    normalizeThreatUrl,
    classifyDestination,
    isTrustedLoopbackUrl,
    pruneThreats
} from "./threat-intel.mjs";

"use strict";

const BYPASS_STORAGE_KEY = "spotFakeOneTimeBypass";
const ACCEPTED_BYPASS_STORAGE_KEY = "spotFakeAcceptedBypassDocuments";
const BYPASS_EXPIRY_ALARM_PREFIX = "spotFakeBypassExpiry:";
const DEV_TEST_KEY = "spotFakeDeveloperIntegrationTest";
const DEV_TEST_FIXTURE = "https://account-login-verify.secure-credential.invalid/signin/password/update?confirm=secure&token=phase4a";
const navigation = createRequestCoordinator();
const committedDocuments = new Map();
const pageSignalVersions = new Map();
const recentResults = new Map();
const RESULT_CACHE_MS = 2 * 60 * 1000;
const checkBeforeStartClaims = createCheckBeforeStartClaims();
let threatCacheQueue = Promise.resolve();
let ruleUpdateQueue = Promise.resolve();
let bypassMutationQueue = Promise.resolve();
let acceptedBypassMutationQueue = Promise.resolve();
diagnostic("service_worker_started", { source: "manifest_v3_service_worker" });
chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});

function isAuthorizedAuthUi(sender) {
    if (sender.id !== chrome.runtime.id) return false;
    try {
        const page = new URL(sender.url || "");
        return page.protocol === "chrome-extension:" && page.host === chrome.runtime.id &&
            ["/options.html", "/popup.html"].includes(page.pathname);
    } catch { return false; }
}

function isAuthorizedExtensionPage(sender, pathname, reference, queryKey = "ref") {
    if (sender.id !== chrome.runtime.id || sender.tab?.id === undefined || !sender.url) return false;
    try {
        const page = new URL(sender.url);
        return page.protocol === "chrome-extension:" && page.host === chrome.runtime.id &&
            page.pathname === pathname && page.searchParams.get(queryKey) === reference;
    } catch { return false; }
}

async function getCheckBeforeRecords() {
    const stored = await chrome.storage.session.get(CHECK_BEFORE_KEY);
    const records = stored[CHECK_BEFORE_KEY] && typeof stored[CHECK_BEFORE_KEY] === "object"
        ? stored[CHECK_BEFORE_KEY] : {};
    const bounded = pruneCheckBeforeRecords(records);
    for (const reference of Object.keys(records)) {
        if (!Object.hasOwn(bounded, reference)) checkBeforeStartClaims.release(reference);
    }
    if (Object.keys(bounded).length !== Object.keys(records).length) {
        await chrome.storage.session.set({ [CHECK_BEFORE_KEY]: bounded });
    }
    return bounded;
}

async function putCheckBeforeRecord(record) {
    const records = await getCheckBeforeRecords();
    records[record.reference] = record;
    await chrome.storage.session.set({ [CHECK_BEFORE_KEY]: records });
    return record;
}

async function deleteCheckBeforeRecord(reference, tabId) {
    const records = await getCheckBeforeRecords();
    const result = removeCheckBeforeRecord(records, reference, tabId);
    if (!result.removed) return null;
    checkBeforeStartClaims.release(reference);
    await chrome.storage.session.set({ [CHECK_BEFORE_KEY]: result.records });
    return result.removed;
}

function checkBeforePageUrl(reference) {
    return chrome.runtime.getURL(`check-before.html?ref=${encodeURIComponent(reference)}`);
}

function serializeBypassMutation(operation) {
    const task = bypassMutationQueue.then(operation);
    bypassMutationQueue = task.catch(() => {});
    return task;
}

function bypassExpiryAlarmName(tabId) {
    return `${BYPASS_EXPIRY_ALARM_PREFIX}${tabId}`;
}

function scheduleBypassExpiry(tabId, expiresAt) {
    chrome.alarms.create(bypassExpiryAlarmName(tabId), { when: expiresAt });
}

async function bypassUrlFingerprint(url) {
    const normalized = normalizeThreatUrl(url);
    if (!normalized) return null;
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalized));
    return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function persistAcceptedBypassDocument(tabId, url, documentId, expiresAt = null, correlationId = null, ruleId = null, navigationGeneration = null) {
    const task = acceptedBypassMutationQueue.then(async () => {
        const fingerprint = await bypassUrlFingerprint(url);
        if (!fingerprint) return;
        const stored = await chrome.storage.session.get(ACCEPTED_BYPASS_STORAGE_KEY);
        const accepted = stored[ACCEPTED_BYPASS_STORAGE_KEY] && typeof stored[ACCEPTED_BYPASS_STORAGE_KEY] === "object"
            ? stored[ACCEPTED_BYPASS_STORAGE_KEY] : {};
        accepted[String(tabId)] = {
            fingerprint,
            documentId,
            ...(documentId === null ? { expiresAt: Math.min(Number.isFinite(expiresAt) ? expiresAt : Date.now() + 15_000, Date.now() + 15_000) } : {}),
            ...(typeof correlationId === "string" ? { correlationId } : {}),
            ...(Number.isInteger(ruleId) ? { ruleId } : {})
        };
        await chrome.storage.session.set({ [ACCEPTED_BYPASS_STORAGE_KEY]: accepted });
        await diagnostic("bypass_navigation_stage", {
            tab_id: tabId, navigation_generation: navigationGeneration, rule_id: ruleId, correlation_id: correlationId,
            url_fingerprint: fingerprint, expires_at: accepted[String(tabId)].expiresAt,
            event_stage: documentId === null ? "accepted_document_marker_created" : "accepted_document_marker_associated",
            result: "stored"
        });
    });
    acceptedBypassMutationQueue = task.catch(() => {});
    await task;
}

async function hasStoredBypassNavigationInFlight(tabId, url) {
    const fingerprint = await bypassUrlFingerprint(url);
    if (!fingerprint) return false;
    const stored = await chrome.storage.session.get(ACCEPTED_BYPASS_STORAGE_KEY);
    const accepted = stored[ACCEPTED_BYPASS_STORAGE_KEY]?.[String(tabId)];
    if (accepted?.fingerprint !== fingerprint || accepted.documentId !== null ||
        !Number.isFinite(accepted.expiresAt) || accepted.expiresAt <= Date.now()) return null;
    return { correlationId: accepted.correlationId, ruleId: accepted.ruleId, expiresAt: accepted.expiresAt };
}

async function logBypassRulePresence({ tabId, url, ruleId, correlationId, navigationGeneration, expiresAt, eventStage = "allow_rule_presence" }) {
    if (!Number.isInteger(ruleId)) return null;
    const present = (await chrome.declarativeNetRequest.getSessionRules()).some(rule => rule.id === ruleId);
    await diagnostic("bypass_navigation_stage", {
        tab_id: tabId, navigation_generation: navigationGeneration, rule_id: ruleId, correlation_id: correlationId,
        url_fingerprint: await bypassUrlFingerprint(url), expires_at: expiresAt,
        event_stage: eventStage, result: present ? "present" : "absent"
    });
    return present;
}

async function reconcileStoredAcceptedBypassDocument(tabId, url, documentId, navigationGeneration = null) {
    const task = acceptedBypassMutationQueue.then(async () => {
        const fingerprint = await bypassUrlFingerprint(url);
        if (!fingerprint) return;
        const stored = await chrome.storage.session.get(ACCEPTED_BYPASS_STORAGE_KEY);
        const accepted = stored[ACCEPTED_BYPASS_STORAGE_KEY] && typeof stored[ACCEPTED_BYPASS_STORAGE_KEY] === "object"
            ? { ...stored[ACCEPTED_BYPASS_STORAGE_KEY] } : {};
        const previous = accepted[String(tabId)];
        if (!previous) return;
        if (previous.fingerprint === fingerprint && previous.documentId === null && previous.expiresAt > Date.now()) {
            accepted[String(tabId)] = { ...previous, fingerprint, documentId };
        } else if (previous.documentId !== documentId) {
            delete accepted[String(tabId)];
        }
        await chrome.storage.session.set({ [ACCEPTED_BYPASS_STORAGE_KEY]: accepted });
        if (accepted[String(tabId)]?.documentId === documentId) {
            await diagnostic("bypass_navigation_stage", {
                tab_id: tabId, navigation_generation: navigationGeneration,
                correlation_id: previous?.correlationId, rule_id: previous?.ruleId,
                url_fingerprint: fingerprint, event_stage: "on_committed_received", result: "restored_accepted_navigation"
            });
            await diagnostic("bypass_navigation_stage", {
                tab_id: tabId, navigation_generation: navigationGeneration,
                correlation_id: previous?.correlationId, rule_id: previous?.ruleId,
                url_fingerprint: fingerprint, event_stage: "accepted_document_marker_associated", result: "restored"
            });
        }
    });
    acceptedBypassMutationQueue = task.catch(() => {});
    await task;
}

function clearStoredAcceptedBypassDocument(tabId, { reason = "new_navigation", navigationGeneration = null } = {}) {
    const task = acceptedBypassMutationQueue.then(async () => {
        const stored = await chrome.storage.session.get(ACCEPTED_BYPASS_STORAGE_KEY);
        const accepted = stored[ACCEPTED_BYPASS_STORAGE_KEY] && typeof stored[ACCEPTED_BYPASS_STORAGE_KEY] === "object"
            ? { ...stored[ACCEPTED_BYPASS_STORAGE_KEY] } : {};
        if (!Object.hasOwn(accepted, String(tabId))) return;
        const previous = accepted[String(tabId)];
        delete accepted[String(tabId)];
        await chrome.storage.session.set({ [ACCEPTED_BYPASS_STORAGE_KEY]: accepted });
        await diagnostic("bypass_navigation_stage", {
            tab_id: tabId, navigation_generation: navigationGeneration,
            correlation_id: previous?.correlationId, rule_id: previous?.ruleId,
            url_fingerprint: previous?.fingerprint, event_stage: "accepted_document_marker_cleared", result: reason
        });
    });
    acceptedBypassMutationQueue = task.catch(() => {});
    return task;
}

async function isBypassProtectedDocument(tabId, url, token, documentId) {
    if (navigation.isBypassAccepted(tabId, url, token, documentId)) return true;
    const normalized = normalizeThreatUrl(url);
    if (!normalized) return false;
    if (typeof documentId === "string") {
        const fingerprint = await bypassUrlFingerprint(normalized);
        const stored = await chrome.storage.session.get(ACCEPTED_BYPASS_STORAGE_KEY);
        const accepted = stored[ACCEPTED_BYPASS_STORAGE_KEY]?.[String(tabId)];
        if (accepted?.fingerprint === fingerprint && (accepted.documentId === documentId ||
            (accepted.documentId === null && accepted.expiresAt > Date.now()))) return true;
    }
    const bypasses = await getOneTimeBypass();
    const bypass = bypasses[String(tabId)];
    if (!bypass) return false;
    if (!Number.isFinite(bypass.expiresAt) || bypass.expiresAt <= Date.now()) {
        void expireOneTimeBypass(tabId);
        return false;
    }
    return bypass.url === normalized;
}

async function createCheckBeforeTab(targetUrl, sender) {
    if (!isAuthorizedAuthUi(sender) || sender.url !== chrome.runtime.getURL("popup.html")) {
        throw new Error("Start a check from the Spot the Fake popup.");
    }
    const normalized = normalizeCheckBeforeTarget(targetUrl);
    if (!normalized) throw new Error("Enter a valid HTTP or HTTPS URL without embedded credentials.");
    const tab = await chrome.tabs.create({ url: "about:blank", active: true });
    if (!Number.isInteger(tab.id)) throw new Error("Could not create a protected check tab.");
    const reference = crypto.randomUUID();
    const record = createCheckBeforeRecord(normalized, tab.id, reference);
    if (!record) {
        await chrome.tabs.remove(tab.id).catch(() => {});
        throw new Error("Could not create a valid check session.");
    }
    try {
        await putCheckBeforeRecord(record);
        await chrome.alarms.create("spotFakeCheckBeforeCleanup", { periodInMinutes: 1 });
        await chrome.tabs.update(tab.id, { url: checkBeforePageUrl(reference) });
        return { success: true };
    } catch (error) {
        await deleteCheckBeforeRecord(reference, tab.id).catch(() => {});
        await chrome.tabs.remove(tab.id).catch(() => {});
        throw error;
    }
}

async function authorizeCheckBeforeMessage(sender, reference, pagePath = "/check-before.html", queryKey = "ref") {
    if (!isAuthorizedExtensionPage(sender, pagePath, reference, queryKey)) return null;
    const records = await getCheckBeforeRecords();
    const record = records[reference];
    return isCheckBeforeRecordValid(record, sender.tab.id, reference) ? record : null;
}

async function startCheckBefore(reference, sender) {
    if (!isAuthorizedExtensionPage(sender, "/check-before.html", reference)) {
        return { success: false, status: "unknown", retryable: false, error: CHECK_BEFORE_EXPIRED_MESSAGE };
    }
    if (!checkBeforeStartClaims.claim(reference)) return { success: true, status: "checking" };
    try {
        return await runCheckBeforeStart(reference, sender);
    } finally {
        checkBeforeStartClaims.release(reference);
    }
}

async function runCheckBeforeStart(reference, sender) {
    const record = await authorizeCheckBeforeMessage(sender, reference);
    if (!record) return { success: false, status: "unknown", retryable: false, error: CHECK_BEFORE_EXPIRED_MESSAGE };
    const gateUrl = checkBeforePageUrl(reference);
    let gateNavigationToken = navigation.tokenFor(sender.tab.id, gateUrl);
    const initialTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
    if (initialTab?.url !== gateUrl) return { success: false, status: "unknown", error: "The check page changed. The destination has not been opened." };
    if (gateNavigationToken === undefined) gateNavigationToken = navigation.begin(sender.tab.id, gateUrl);
    if (record.status === "checking") {
        const interrupted = transitionCheckBefore(record, "interrupted");
        if (interrupted) await putCheckBeforeRecord(interrupted);
        return { success: true, status: "unknown", message: "The check was interrupted when the extension restarted. Retry to check again; the destination has not been opened." };
    }
    const started = transitionCheckBefore(record, "start");
    if (!started) return { success: false, status: "unknown", error: "This check is no longer available. The destination has not been opened." };
    await putCheckBeforeRecord(started);
    try {
        const privateNetworkExcluded = await excludePrivateDestination(started.targetUrl);
        const result = privateNetworkExcluded
            ? { allowed: true, risk_level: "UNKNOWN", error: true }
            : await checkURL(started.targetUrl, { omitUrlDiagnostics: true });
        const records = await getCheckBeforeRecords();
        const current = records[reference];
        const currentTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
        const latestRecord = (await getCheckBeforeRecords())[reference];
        if (!current || !isCheckBeforeAssessmentCurrent(latestRecord, started, sender.tab.id, reference) ||
            current.tabId !== sender.tab.id || current.status !== "checking" ||
            !isCheckBeforeRecordValid(current, sender.tab.id, reference) || currentTab?.url !== gateUrl ||
            !navigation.isCurrent(sender.tab.id, gateUrl, gateNavigationToken)) {
            return { success: false, status: "unknown", error: "This check is no longer current. The destination has not been opened." };
        }
        const decision = classifyCheckBeforeResult(result);
        if (decision === "unknown") {
            await putCheckBeforeRecord(transitionCheckBefore(current, "unknown"));
            return {
                success: true,
                status: "unknown",
                message: privateNetworkExcluded
                    ? "This private-network destination is excluded from remote analysis by your settings. It has not been opened."
                    : "The backend could not verify this destination. It has not been opened."
            };
        }
        if (decision === "threat") {
            const reasons = Array.isArray(result.reasons)
                ? result.reasons.filter(reason => typeof reason === "string").slice(0, 10).map(reason => reason.slice(0, 300)) : [];
            const threat = transitionCheckBefore(current, "threat");
            Object.assign(threat, {
                riskPoints: Number.isFinite(result.risk_points) ? result.risk_points : null,
                reasons,
                ...(typeof result.scan_reference === "string" ? { scanReference: result.scan_reference } : {})
            });
            await putCheckBeforeRecord(threat);
            await addConfirmedDomains(result).catch(() => {});
            const cached = await addThreat(current.targetUrl, result).catch(() => null);
            const storedThreat = (await getCheckBeforeRecords())[reference];
            if (!storedThreat || storedThreat.status !== "threat" || storedThreat.targetUrl !== current.targetUrl ||
                !isCheckBeforeRecordValid(storedThreat, sender.tab.id, reference) ||
                !navigation.isCurrent(sender.tab.id, gateUrl, gateNavigationToken)) {
                return { success: false, status: "unknown", error: "The check page changed before the warning could be shown." };
            }
            if (cached) storedThreat.ruleId = cached.rule_id;
            await putCheckBeforeRecord(storedThreat);
            await saveTabResult(sender.tab.id, result);
            const threatStillCurrent = (await getCheckBeforeRecords())[reference];
            const threatTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
            if (threatStillCurrent?.status !== "threat" || threatStillCurrent.targetUrl !== current.targetUrl ||
                !isCheckBeforeRecordValid(threatStillCurrent, sender.tab.id, reference) || threatTab?.url !== gateUrl ||
                !navigation.isCurrent(sender.tab.id, gateUrl, gateNavigationToken)) {
                return { success: false, status: "unknown", error: "The check page changed before the warning could be shown." };
            }
            await chrome.tabs.update(sender.tab.id, {
                url: chrome.runtime.getURL(`blocked/blocked.html?checkBefore=${encodeURIComponent(reference)}`)
            });
            await diagnostic("risk_decision", { risk_level: "HIGH", risk_points: threat.riskPoints, decision: "confirmed_threat", source: "check_before_opening" });
            return { success: true, status: "threat" };
        }

        const allowed = transitionCheckBefore(current, "allowed");
        await putCheckBeforeRecord(allowed);
        await saveTabResult(sender.tab.id, result);
        const proceeding = transitionCheckBefore(allowed, "proceed");
        if (proceeding) proceeding.navigationClaimed = true;
        if (!proceeding || !isCheckBeforeRecordValid(proceeding, sender.tab.id, reference) ||
            (await chrome.tabs.get(sender.tab.id).catch(() => null))?.url !== checkBeforePageUrl(reference)) {
            await putCheckBeforeRecord(transitionCheckBefore(allowed, "unknown"));
            return { success: false, status: "unknown", error: "The check page changed before navigation. The destination has not been opened." };
        }
        await putCheckBeforeRecord(proceeding);
        const proceedingRecord = (await getCheckBeforeRecords())[reference];
        const proceedingTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
        const navigationCurrent = navigation.isCurrent(sender.tab.id, gateUrl, gateNavigationToken);
        if (!canIssueCheckBeforeNavigation(proceedingRecord, proceeding, {
            tabId: sender.tab.id,
            reference,
            gateUrl,
            currentTabUrl: proceedingTab?.url,
            navigationCurrent
        })) {
            await deleteCheckBeforeRecord(reference, sender.tab.id);
            return { success: false, status: "unknown", error: "The check page changed before navigation. The destination has not been opened." };
        }
        try {
            // Chrome cannot necessarily cancel a tabs.update after it accepts it; keep all identity and expiry checks immediately above this call.
            await chrome.tabs.update(sender.tab.id, { url: proceeding.targetUrl });
        } catch (error) {
            await putCheckBeforeRecord(transitionCheckBefore({ ...proceeding, status: "checking" }, "unknown"));
            throw error;
        }
        await diagnostic("risk_decision", { risk_level: result.risk_level, risk_points: result.risk_points, decision: "allowed_by_backend", source: "check_before_opening" });
        return { success: true, status: "allowed" };
    } catch (error) {
        const records = await getCheckBeforeRecords().catch(() => ({}));
        const current = records[reference];
        if (current?.status === "checking") await putCheckBeforeRecord(transitionCheckBefore(current, "unknown")).catch(() => {});
        return { success: true, status: "unknown", message: "The analysis service is unavailable or returned an invalid result. The destination has not been opened." };
    }
}

async function getCheckBeforeStatus(reference, sender) {
    let record = await authorizeCheckBeforeMessage(sender, reference);
    if (!record) return { success: false, retryable: false, error: CHECK_BEFORE_EXPIRED_MESSAGE };
    if (checkBeforeStartClaims.has(reference)) {
        return { success: true, status: "checking", displayUrl: getCheckBeforeDisplayUrl({ displayUrl: sanitizeUrlForDisplay(record.targetUrl) }) };
    }
    if (record.status === "checking") {
        record = transitionCheckBefore(record, "interrupted");
        if (record) await putCheckBeforeRecord(record);
    }
    if (record.status === "proceeding" && record.navigationClaimed === true) {
        record = transitionCheckBefore(record, "unknown");
        if (record) await putCheckBeforeRecord(record);
        return {
            success: true,
            status: "unknown",
            displayUrl: sanitizeUrlForDisplay(record?.targetUrl),
            message: "The extension restarted while opening this destination. Its navigation result is uncertain; submit it again from the popup to verify it before opening."
        };
    }
    if (["threat", "allowed", "proceeding"].includes(record.status)) {
        if (!checkBeforeStartClaims.claim(reference)) {
            return { success: true, status: "checking", displayUrl: sanitizeUrlForDisplay(record.targetUrl) };
        }
        try {
            return await recoverCheckBeforeStatus(reference, sender, record);
        } finally {
            checkBeforeStartClaims.release(reference);
        }
    }
    return {
        success: true,
        status: record.status,
        displayUrl: sanitizeUrlForDisplay(record.targetUrl),
        ...(record.status === "unknown" ? { message: "The prior check did not complete. Retry to check again; the destination has not been opened." } : {})
    };
}

async function recoverCheckBeforeStatus(reference, sender, originalRecord) {
    let record = originalRecord;
    if (record.status === "threat") {
        const gateUrl = checkBeforePageUrl(reference);
        const initialTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
        if (initialTab?.url !== gateUrl) {
            await deleteCheckBeforeRecord(reference, sender.tab.id);
            return { success: false, retryable: false, error: "The check page changed." };
        }
        let gateToken = navigation.tokenFor(sender.tab.id, gateUrl);
        if (gateToken === undefined) gateToken = navigation.begin(sender.tab.id, gateUrl);
        const latest = (await getCheckBeforeRecords())[reference];
        const currentTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
        if (latest?.status !== "threat" || latest.targetUrl !== record.targetUrl || latest.expiresAt !== record.expiresAt ||
            currentTab?.url !== gateUrl || !navigation.isCurrent(sender.tab.id, gateUrl, gateToken)) {
            return { success: false, retryable: false, error: "This warning is no longer current." };
        }
        await chrome.tabs.update(sender.tab.id, {
            url: chrome.runtime.getURL(`blocked/blocked.html?checkBefore=${encodeURIComponent(reference)}`)
        });
    } else if (["allowed", "proceeding"].includes(record.status)) {
        const gateUrl = checkBeforePageUrl(reference);
        const tab = await chrome.tabs.get(sender.tab.id).catch(() => null);
        if (tab?.url === gateUrl) {
            let gateToken = navigation.tokenFor(sender.tab.id, gateUrl);
            if (gateToken === undefined) gateToken = navigation.begin(sender.tab.id, gateUrl);
            const proceeding = record.status === "proceeding" ? record : transitionCheckBefore(record, "proceed");
            const latest = (await getCheckBeforeRecords())[reference];
            const tabBeforeUpdate = await chrome.tabs.get(sender.tab.id).catch(() => null);
            if (proceeding && latest?.status === record.status && latest.targetUrl === record.targetUrl &&
                latest.expiresAt === record.expiresAt && isCheckBeforeRecordValid(proceeding, sender.tab.id, reference) &&
                tabBeforeUpdate?.url === gateUrl && navigation.isCurrent(sender.tab.id, gateUrl, gateToken)) {
                proceeding.navigationClaimed = true;
                await putCheckBeforeRecord(proceeding);
                const confirmed = (await getCheckBeforeRecords())[reference];
                const lastTab = await chrome.tabs.get(sender.tab.id).catch(() => null);
                const navigationCurrent = navigation.isCurrent(sender.tab.id, gateUrl, gateToken);
                if (canIssueCheckBeforeNavigation(confirmed, proceeding, {
                    tabId: sender.tab.id,
                    reference,
                    gateUrl,
                    currentTabUrl: lastTab?.url,
                    navigationCurrent
                })) {
                    // Chrome may complete an update it has already accepted, so validate immediately before issuing it.
                    await chrome.tabs.update(sender.tab.id, { url: proceeding.targetUrl });
                } else {
                    record = transitionCheckBefore({ ...record, status: "checking" }, "unknown");
                    if (record) await putCheckBeforeRecord(record);
                }
            } else {
                record = transitionCheckBefore({ ...record, status: "checking" }, "unknown");
                if (record) await putCheckBeforeRecord(record);
            }
        } else {
            await deleteCheckBeforeRecord(reference, sender.tab.id);
        }
    }
    return {
        success: true,
        status: record.status,
        displayUrl: sanitizeUrlForDisplay(record.targetUrl),
        ...(record.status === "unknown" ? { message: "The prior check did not complete. Retry to check again; the destination has not been opened." } : {})
    };
}

async function getCheckBeforeWarning(reference, sender) {
    const record = await authorizeCheckBeforeMessage(sender, reference, "/blocked/blocked.html", "checkBefore");
    if (!record || record.status !== "threat") return { success: false };
    if (record.scanReference) void reportSecurityOutcome(record.scanReference, "block");
    let hostname = "Unknown";
    try { hostname = new URL(record.targetUrl).hostname; } catch { /* A validated stored URL should parse. */ }
    return {
        success: true,
        targetAvailable: true,
        displayUrl: sanitizeUrlForDisplay(record.targetUrl),
        hostname,
        risk_points: record.riskPoints,
        reasons: Array.isArray(record.reasons) ? record.reasons.slice(0, 10) : []
    };
}

async function handleCheckBeforeNavigation(tabId, url) {
    const records = await getCheckBeforeRecords();
    for (const [reference, record] of Object.entries(records)) {
        if (record.tabId !== tabId) continue;
        if (record.status === "proceeding") {
            const outcome = consumeCheckBeforeProceed(record, tabId, url);
            await deleteCheckBeforeRecord(reference, tabId);
            if (outcome.consumed) return true;
            continue;
        }
        const gateUrl = checkBeforePageUrl(reference);
        const warningUrl = chrome.runtime.getURL(`blocked/blocked.html?checkBefore=${encodeURIComponent(reference)}`);
        if (url !== gateUrl && !(record.status === "threat" && url === warningUrl)) {
            await deleteCheckBeforeRecord(reference, tabId);
        }
    }
    return false;
}

async function cancelCheckBefore(reference, sender) {
    const fromGate = isAuthorizedExtensionPage(sender, "/check-before.html", reference);
    const fromWarning = isAuthorizedExtensionPage(sender, "/blocked/blocked.html", reference, "checkBefore");
    if (!fromGate && !fromWarning) return false;
    return Boolean(await deleteCheckBeforeRecord(reference, sender.tab.id));
}

async function leaveCheckBefore(reference, sender) {
    if (!isAuthorizedExtensionPage(sender, "/check-before.html", reference) &&
        !isAuthorizedExtensionPage(sender, "/blocked/blocked.html", reference, "checkBefore")) return false;
    const removed = await deleteCheckBeforeRecord(reference, sender.tab.id);
    if (!removed) return false;
    await chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
    return true;
}

async function handleAuthMessage(message, sender) {
    if (!isAuthorizedAuthUi(sender)) throw new Error("Sign-in is available only from Spot the Fake extension settings.");
    if (message.type === "AUTH_LOGIN") {
        if (typeof message.email !== "string" || typeof message.password !== "string") throw new Error("Enter an email and password.");
        const session = await loginExtensionAccount(message.email, message.password);
        const stored = await chrome.storage.local.get(THREAT_CACHE_KEY);
        void syncThreatCacheAndApplyRemovals(pruneThreats(stored[THREAT_CACHE_KEY]))
            .catch(error => console.error("[Spot the Fake] Threat cache sync failed:", error));
        return { success: true, user: session.user };
    }
    if (message.type === "AUTH_LOGOUT") {
        return { success: true, ...(await logoutExtensionAccount()) };
    }
    const session = await getExtensionSession();
    return { success: true, connected: Boolean(session), user: session?.user || null };
}

async function getThreats() {
    const stored = await chrome.storage.local.get(THREAT_CACHE_KEY);
    return pruneThreats(stored[THREAT_CACHE_KEY]);
}

async function syncThreatCacheAndApplyRemovals(threats) {
    const removedIds = await syncThreatCache(threats);
    if (!removedIds?.length) return;
    const removed = new Set(removedIds);
    const remaining = { ...threats };
    for (const [key, threat] of Object.entries(remaining)) {
        if (removed.has(await getThreatCacheEntryId(threat.url))) delete remaining[key];
    }
    if (Object.keys(remaining).length === Object.keys(threats).length) return;
    const bounded = pruneThreats(remaining);
    await chrome.storage.local.set({ [THREAT_CACHE_KEY]: bounded });
    await refreshBlockingRules(bounded);
}

function mutateThreatCache(mutator) {
    const operation = threatCacheQueue.then(async () => {
        const stored = await chrome.storage.local.get(THREAT_CACHE_KEY);
        const raw = stored[THREAT_CACHE_KEY] || {};
        const threats = pruneThreats(raw);
        const settings = await chrome.storage.sync.get("spotFakeExcludePrivateNetworks");
        if (settings.spotFakeExcludePrivateNetworks === true) {
            for (const [key, threat] of Object.entries(threats)) {
                if (threat.kind === "url" && classifyDestination(threat.url) === "private-network") {
                    delete threats[key];
                }
            }
        }
        const changedByPruning = JSON.stringify(threats) !== JSON.stringify(raw);
        const changedByMutation = await mutator(threats);
        const boundedThreats = pruneThreats(threats);
        if (changedByPruning || changedByMutation) {
            await chrome.storage.local.set({ [THREAT_CACHE_KEY]: boundedThreats });
            await refreshBlockingRules(boundedThreats);
        }
        return boundedThreats;
    });
    threatCacheQueue = operation.catch(() => {});
    return operation;
}

async function refreshBlockingRules(threats) {
    const operation = ruleUpdateQueue.then(async () => {
        const current = await chrome.declarativeNetRequest.getDynamicRules();
        const managed = current.filter(rule => rule.id >= THREAT_RULE_START && rule.id <= THREAT_RULE_END);
        const next = createBlockingRules(threats, chrome.runtime.getURL("blocked/blocked.html"));
        await chrome.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: managed.map(rule => rule.id),
            addRules: next
        });
        for (const threat of Object.values(threats)) {
            const match = next.find(rule => ruleMatchesUrl(rule, threat.kind === "domain" ? `https://${threat.url}/` : threat.url));
            if (match) threat.rule_id = match.id;
        }
        await chrome.storage.local.set({ [THREAT_CACHE_KEY]: threats });
        return next;
    });
    ruleUpdateQueue = operation.catch(() => {});
    return operation;
}

async function addThreat(url, result, diagnosticContext = {}) {
    const record = createThreatRecord(url, result);
    if (!record) return null;
    const threats = await mutateThreatCache(current => {
        current[record.url] = record;
        return true;
    });
    void syncThreatCacheAndApplyRemovals(threats)
        .catch(error => console.error("[Spot the Fake] Threat cache sync failed:", error));
    const saved = threats[record.url]?.rule_id ? threats[record.url] : null;
    if (saved) await diagnostic("dnr_rule_created", {
        url, rule_id: saved.rule_id, source: "confirmed_threat", tab_id: diagnosticContext.tabId,
        navigation_generation: diagnosticContext.navigationGeneration ?? null,
        correlation_id: diagnosticContext.correlationId, event_stage: "threat_rule_ready"
    });
    return saved;
}

async function addConfirmedDomains(result) {
    if (!Array.isArray(result?.confirmed_malicious_domains)) return;
    const threats = await mutateThreatCache(threats => {
        let changed = false;
        for (const evidence of result.confirmed_malicious_domains.slice(0, 20)) {
            const record = createDomainThreatRecord(evidence?.domain, { ...evidence, scan_reference: result.scan_reference });
            if (record) { threats[record.url] = record; changed = true; }
        }
        return changed;
    });
    void syncThreatCacheAndApplyRemovals(threats)
        .catch(error => console.error("[Spot the Fake] Threat cache sync failed:", error));
}

async function restoreThreatRules() {
    const threats = await mutateThreatCache(() => false);
    await refreshBlockingRules(threats);
    void syncThreatCacheAndApplyRemovals(threats)
        .catch(error => console.error("[Spot the Fake] Threat cache sync failed:", error));
}

async function removePersistedResultUrls() {
    const stored = await chrome.storage.local.get("spotFakeResults");
    const results = stored.spotFakeResults || {};
    let changed = false;
    for (const result of Object.values(results)) {
        if (result && typeof result === "object" && Object.hasOwn(result, "url")) {
            delete result.url;
            changed = true;
        }
    }
    if (changed) await chrome.storage.local.set({ spotFakeResults: results });
}

async function removeSensitiveSessionBypasses() {
    const bypasses = await getOneTimeBypass();
    const removeRuleIds = [];
    let changed = false;
    for (const [tabId, bypass] of Object.entries(bypasses)) {
        if (hasSensitiveUrlData(bypass?.url)) {
            if (Number.isInteger(bypass.ruleId)) removeRuleIds.push(bypass.ruleId);
            delete bypasses[tabId];
            changed = true;
        }
    }
    if (changed) {
        if (removeRuleIds.length) await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds });
        await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses });
    }
}

chrome.runtime.onInstalled.addListener(() => restoreThreatRules().catch(console.error));
chrome.runtime.onStartup.addListener(() => restoreThreatRules().catch(console.error));
chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "sync" && changes.spotFakeExcludePrivateNetworks) {
        restoreThreatRules().catch(error => console.error("[Spot the Fake] Could not apply network-scope setting:", error));
    }
});
restoreThreatRules().catch(error => console.error("[Spot the Fake] Could not restore threat rules:", error));
removePersistedResultUrls().catch(() => {});
removeSensitiveSessionBypasses().catch(() => {});
chrome.alarms.create("spotFakeThreatCacheCleanup", { periodInMinutes: 60 });
void restoreOneTimeBypasses().catch(error => console.error("[Spot the Fake] Could not restore temporary bypasses:", error));
chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === "spotFakeThreatCacheCleanup") {
        restoreThreatRules().catch(error => console.error("[Spot the Fake] Threat cleanup failed:", error));
    }
    if (alarm.name === "spotFakeDeveloperTestCleanup") {
        getDeveloperTest().then(async state => {
            if (state && Date.now() > state.expiresAt) {
                await cleanupDeveloperTest(state);
                await chrome.tabs.remove(state.tabId).catch(() => {});
            }
        }).catch(() => {});
    }
    if (alarm.name === "spotFakeCheckBeforeCleanup") {
        getCheckBeforeRecords().catch(() => {});
    }
    if (alarm.name.startsWith(BYPASS_EXPIRY_ALARM_PREFIX)) {
        const tabId = Number(alarm.name.slice(BYPASS_EXPIRY_ALARM_PREFIX.length));
        if (Number.isInteger(tabId) && tabId >= 0) void expireOneTimeBypass(tabId).catch(error => {
            console.error("[Spot the Fake] Could not expire a temporary bypass:", error);
        });
    }
});

chrome.webNavigation.onCommitted.addListener(details => {
    if (details.frameId === 0) {
        const accepted = navigation.bypassAcceptanceFor(details.tabId, details.url);
        if (accepted) void bypassUrlFingerprint(details.url).then(url_fingerprint => diagnostic("bypass_navigation_stage", {
            tab_id: details.tabId, navigation_generation: navigation.tokenFor(details.tabId, details.url) ?? null,
            correlation_id: accepted.correlationId, rule_id: accepted.ruleId,
            url_fingerprint, event_stage: "on_committed_received", result: "accepted_navigation"
        }));
    }
    if (details.frameId === 0 && details.documentId) {
        committedDocuments.set(details.tabId, details.documentId);
        const accepted = navigation.bypassAcceptanceFor(details.tabId, details.url);
        if (navigation.associateBypassDocument(details.tabId, details.url, details.documentId)) {
            void persistAcceptedBypassDocument(details.tabId, details.url, details.documentId, null, accepted?.correlationId, accepted?.ruleId, navigation.tokenFor(details.tabId, details.url) ?? null).catch(() => {});
            void bypassUrlFingerprint(details.url).then(url_fingerprint => diagnostic("bypass_navigation_stage", {
                tab_id: details.tabId, navigation_generation: navigation.tokenFor(details.tabId, details.url) ?? null,
                correlation_id: accepted?.correlationId, rule_id: accepted?.ruleId,
                url_fingerprint, event_stage: "accepted_document_marker_associated", result: "committed"
            }));
        } else {
            void reconcileStoredAcceptedBypassDocument(details.tabId, details.url, details.documentId, navigation.tokenFor(details.tabId, details.url) ?? null).catch(() => {});
        }
    }
    if (details.frameId === 0) finishDeveloperTestNavigation(details).catch(() => {});
});

chrome.webNavigation.onErrorOccurred.addListener(details => {
    if (details.frameId !== 0) return;
    const accepted = navigation.bypassAcceptanceFor(details.tabId, details.url);
    if (!accepted) return;
    void bypassUrlFingerprint(details.url).then(url_fingerprint => diagnostic("bypass_navigation_stage", {
        tab_id: details.tabId, navigation_generation: navigation.tokenFor(details.tabId, details.url) ?? null,
        correlation_id: accepted.correlationId, rule_id: accepted.ruleId,
        url_fingerprint, event_stage: "on_error_occurred_received", result: "accepted_navigation_error"
    }));
});

function rescanAfterClientNavigation(details) {
    if (details.frameId !== 0 || details.tabId < 0 || isIgnoredBrowserURL(details.url)) return;
    navigation.begin(details.tabId, details.url);
    pageSignalVersions.delete(details.tabId);
    if (details.documentId) committedDocuments.set(details.tabId, details.documentId);
    chrome.tabs.sendMessage(details.tabId, { type: "RESCAN_PAGE_SIGNALS" }).catch(() => {});
}

chrome.webNavigation.onHistoryStateUpdated.addListener(rescanAfterClientNavigation);
chrome.webNavigation.onReferenceFragmentUpdated.addListener(rescanAfterClientNavigation);

async function getDeveloperTest() {
    const stored = await chrome.storage.session.get(DEV_TEST_KEY);
    return stored[DEV_TEST_KEY] || null;
}

async function setDeveloperTest(state) {
    if (state) await chrome.storage.session.set({ [DEV_TEST_KEY]: state });
    else await chrome.storage.session.remove(DEV_TEST_KEY);
}

function isDevelopmentInstall() {
    return chrome.management?.getSelf ? chrome.management.getSelf().then(info => info.installType === "development") : Promise.resolve(false);
}

async function startDeveloperTest(sender) {
    const senderUrl = sender.url || sender.tab?.url || "";
    const authorizedPage = sender.id === chrome.runtime.id && senderUrl === chrome.runtime.getURL("options.html");
    if (!authorizedPage || !(await isDevelopmentInstall())) throw new Error("Developer integration test is available only from the unpacked extension settings page.");
    const prior = await getDeveloperTest();
    if (prior) throw new Error("A developer integration test is already active.");

    const result = await checkURL(DEV_TEST_FIXTURE);
    if (!isConfirmedThreat(result)) {
        await diagnostic("risk_decision", { url: DEV_TEST_FIXTURE, decision: result?.error ? "unknown" : "not_confirmed", risk_level: result?.risk_level, risk_points: result?.risk_points });
        throw new Error("The local backend did not confirm the synthetic .invalid fixture; no DNR test rule was created.");
    }
    await diagnostic("risk_decision", { url: DEV_TEST_FIXTURE, decision: "confirmed_threat", risk_level: result.risk_level, risk_points: result.risk_points, phishing_probability: result.phishing_probability, source: "developer_test" });

    const token = crypto.randomUUID();
    const tab = await chrome.tabs.create({ url: "about:blank", active: true });
    const sessionRules = await chrome.declarativeNetRequest.getSessionRules();
    const usedIds = new Set(sessionRules.map(rule => rule.id));
    let ruleId = 90000;
    while (usedIds.has(ruleId) && ruleId <= 99999) ruleId += 1;
    if (ruleId > 99999) {
        await chrome.tabs.remove(tab.id).catch(() => {});
        throw new Error("No developer test rule ID is available.");
    }
    const warningUrl = chrome.runtime.getURL(`blocked/blocked.html?diagnosticTest=${encodeURIComponent(token)}`);
    const rule = createDeveloperTestRule(ruleId, tab.id, DEV_TEST_FIXTURE, warningUrl);
    if (!rule) {
        await chrome.tabs.remove(tab.id).catch(() => {});
        throw new Error("Could not construct a safe .invalid test rule.");
    }
    const expiresAt = Date.now() + 120000;
    await setDeveloperTest({ token, tabId: tab.id, targetUrl: DEV_TEST_FIXTURE, ruleId, expiresAt, status: "running" });
    try {
        await chrome.alarms.create("spotFakeDeveloperTestCleanup", { when: expiresAt });
        await chrome.declarativeNetRequest.updateSessionRules({ addRules: [rule] });
        await diagnostic("dnr_rule_created", { url: DEV_TEST_FIXTURE, rule_id: ruleId, source: "developer_test" });
        await chrome.tabs.update(tab.id, { url: DEV_TEST_FIXTURE });
        return { success: true, tabId: tab.id };
    } catch (error) {
        await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ruleId] }).catch(() => {});
        await setDeveloperTest(null);
        await chrome.tabs.remove(tab.id).catch(() => {});
        throw error;
    }
}

async function finishDeveloperTestNavigation(details) {
    const state = await getDeveloperTest();
    if (!state || details.tabId !== state.tabId || Date.now() > state.expiresAt) return;
    let parsed;
    try { parsed = new URL(details.url); } catch { return; }
    if (parsed.protocol !== "chrome-extension:" || parsed.pathname !== "/blocked/blocked.html" || parsed.searchParams.get("diagnosticTest") !== state.token) return;
    await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [state.ruleId] });
    const remaining = await chrome.declarativeNetRequest.getSessionRules();
    const removed = !remaining.some(rule => rule.id === state.ruleId);
    await setDeveloperTest({ ...state, status: removed ? "passed" : "failed", ruleRemoved: removed });
    await diagnostic("warning_page_redirected", { url: state.targetUrl, rule_id: state.ruleId, source: "developer_test", result: removed ? "rule_removed" : "rule_still_present" });
}

async function finishDeveloperTest(sender, token) {
    const state = await getDeveloperTest();
    if (!state) return null;
    const pageUrl = sender.url || sender.tab?.url || "";
    let parsed;
    try { parsed = new URL(pageUrl); } catch { return null; }
    if (sender.id !== chrome.runtime.id || sender.tab?.id !== state?.tabId ||
        parsed.protocol !== "chrome-extension:" || parsed.pathname !== "/blocked/blocked.html" ||
        parsed.searchParams.get("diagnosticTest") !== token || state.token !== token) return null;
    return state;
}

async function cleanupDeveloperTest(state) {
    await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [state.ruleId] }).catch(() => {});
    await setDeveloperTest(null);
    await chrome.alarms.clear("spotFakeDeveloperTestCleanup");
}

/* --------------------------------
   ONE-TIME USER OVERRIDE
-------------------------------- */

// Read all active overrides.
async function getOneTimeBypass() {
    const stored = await chrome.storage.session.get(
        BYPASS_STORAGE_KEY
    );

    return stored[BYPASS_STORAGE_KEY] || {};
}

async function removeBypassRule(ruleId, { tabId, url, expiresAt, reason = "cleanup", correlationId, navigationGeneration, eventStage = "rule_removal" } = {}) {
    if (Number.isInteger(ruleId)) {
        await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ruleId] });
        const remaining = await chrome.declarativeNetRequest.getSessionRules();
        await diagnostic("bypass_rule_removed", {
            rule_id: ruleId, tab_id: tabId, url_fingerprint: url ? await bypassUrlFingerprint(url) : undefined,
            expires_at: expiresAt, correlation_id: correlationId, navigation_generation: navigationGeneration,
            event_stage: eventStage, result: remaining.some(rule => rule.id === ruleId) ? "still_present" : "removed", reason
        });
        if (remaining.some(rule => rule.id === ruleId)) throw new Error("Temporary bypass rule remained installed after removal.");
    }
}

async function consumeOneTimeBypass(tabId, url) {
    return serializeBypassMutation(async () => {
        const bypasses = await getOneTimeBypass();
        const key = String(tabId);
        const bypass = bypasses[key];
        if (!bypass) return false;
        const target = normalizeThreatUrl(url);
        const currentNavigation = navigation.currentFor(tabId);
        const currentToken = currentNavigation && normalizeThreatUrl(currentNavigation.url) === target
            ? currentNavigation.token : undefined;
        if (bypass.status !== "pending") return false;
        const matching = bypass.expiresAt > Date.now() && bypass.url === target && currentToken !== undefined;
        if (matching) {
            navigation.markBypassAccepted(tabId, currentNavigation.url, currentToken, {
                correlationId: bypass.correlationId, ruleId: bypass.ruleId, expiresAt: bypass.expiresAt
            });
            await persistAcceptedBypassDocument(tabId, currentNavigation.url, null, bypass.expiresAt, bypass.correlationId, bypass.ruleId, currentToken);
            const documentId = committedDocuments.get(tabId);
            if (documentId && navigation.associateBypassDocument(tabId, currentNavigation.url, documentId)) {
                void persistAcceptedBypassDocument(tabId, currentNavigation.url, documentId, null, bypass.correlationId, bypass.ruleId, currentToken).catch(() => {});
            }
        }
        await diagnostic("bypass_navigation_stage", {
            correlation_id: bypass.correlationId, tab_id: tabId, navigation_generation: currentToken ?? null,
            rule_id: bypass.ruleId, url_fingerprint: await bypassUrlFingerprint(target || url), expires_at: bypass.expiresAt,
            event_stage: "main_frame_bypass_consumption", result: matching ? "accepted" : "rejected"
        });
        bypass.status = matching ? "consumed" : "expired";
        await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses });
        let removed = true;
        await removeBypassRule(bypass.ruleId, {
            tabId, url: bypass.url, expiresAt: bypass.expiresAt, reason: matching ? "consumed" : "not_matching_or_expired",
            correlationId: bypass.correlationId, navigationGeneration: currentToken, eventStage: "main_frame_bypass_consumption"
        }).catch(error => {
            removed = false;
            console.error("[Spot the Fake] Could not remove a consumed bypass rule:", error);
            if (Number.isFinite(bypass.expiresAt)) scheduleBypassExpiry(tabId, Math.max(Date.now() + 30_000, bypass.expiresAt));
        });
        if (removed) {
            const latest = await getOneTimeBypass();
            if (latest[key]?.ruleId === bypass.ruleId) {
                delete latest[key];
                await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: latest });
            }
            await chrome.alarms.clear(bypassExpiryAlarmName(tabId));
        }
        return matching;
    });
}

async function expireOneTimeBypass(tabId, force = false) {
    return serializeBypassMutation(async () => {
        const bypasses = await getOneTimeBypass();
        const key = String(tabId);
        const bypass = bypasses[key];
        if (!bypass) {
            await chrome.alarms.clear(bypassExpiryAlarmName(tabId));
            return false;
        }
        if (!force && Number.isFinite(bypass.expiresAt) && bypass.expiresAt > Date.now()) {
            scheduleBypassExpiry(tabId, bypass.expiresAt);
            return false;
        }
        try {
            await removeBypassRule(bypass.ruleId, {
                tabId, url: bypass.url, expiresAt: bypass.expiresAt, reason: "expiry",
                correlationId: bypass.correlationId, eventStage: "expiry"
            });
        } catch (error) {
            scheduleBypassExpiry(tabId, Date.now() + 30_000);
            throw error;
        }
        delete bypasses[key];
        await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses });
        await chrome.alarms.clear(bypassExpiryAlarmName(tabId));
        return true;
    });
}

async function restoreOneTimeBypasses() {
    const bypasses = await getOneTimeBypass();
    for (const [tab, bypass] of Object.entries(bypasses)) {
        const tabId = Number(tab);
        if (!Number.isInteger(tabId) || tabId < 0) {
            await removeBypassRule(bypass?.ruleId, {
                tabId, url: bypass?.url, expiresAt: bypass?.expiresAt, reason: "invalid_tab_state",
                correlationId: bypass?.correlationId, eventStage: "restore_cleanup"
            }).catch(() => {});
            await serializeBypassMutation(async () => {
                const latest = await getOneTimeBypass();
                delete latest[tab];
                await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: latest });
            });
        } else if (!bypass || !Number.isFinite(bypass.expiresAt) || bypass.expiresAt <= Date.now() ||
            !Number.isInteger(bypass.ruleId) || normalizeThreatUrl(bypass.url) !== bypass.url) {
            await expireOneTimeBypass(tabId, true).catch(() => {});
        } else {
            scheduleBypassExpiry(tabId, bypass.expiresAt);
        }
    }
}

async function isPendingOneTimeBypass(tabId, url) {
    const bypass = (await getOneTimeBypass())[String(tabId)];
    if (!bypass) return false;
    if (!Number.isFinite(bypass.expiresAt) || bypass.expiresAt <= Date.now()) {
        void expireOneTimeBypass(tabId).catch(() => {});
        return false;
    }
    return bypass.status === "pending" && bypass.url === normalizeThreatUrl(url);
}

async function findThreatForRule(ruleId) {
    const threats = await getThreats();
    return Object.values(threats).find(threat => threat.rule_id === ruleId) || null;
}

async function allowOnce(tabId, targetUrl, ruleId, sender, checkBeforeReference = null) {
    if (sender.id !== chrome.runtime.id || sender.tab?.id !== tabId || !sender.tab?.url) throw new Error("Invalid warning page.");
    const warningPage = new URL(sender.tab.url);
    if (warningPage.protocol !== "chrome-extension:" || warningPage.host !== chrome.runtime.id ||
        warningPage.pathname !== "/blocked/blocked.html") {
        throw new Error("The warning page is not authorized to bypass this threat.");
    }
    const normalized = normalizeThreatUrl(targetUrl);
    if (!normalized) throw new Error("Invalid or expired threat bypass.");
    if (checkBeforeReference) {
        const record = await authorizeCheckBeforeMessage(sender, checkBeforeReference, "/blocked/blocked.html", "checkBefore");
        if (!record || record.status !== "threat" || record.targetUrl !== normalizeCheckBeforeTarget(targetUrl) ||
            warningPage.searchParams.get("checkBefore") !== checkBeforeReference) {
            throw new Error("Invalid or expired check-before bypass.");
        }
    } else {
        if (warningPage.searchParams.get("ruleId") !== String(ruleId)) throw new Error("The warning page is not authorized to bypass this threat.");
        const threat = await findThreatForRule(Number(ruleId));
        if (!threat || threat.kind !== "url" || threat.url !== normalized) throw new Error("Invalid or expired threat bypass.");
    }
    const expiresAt = Date.now() + ONE_TIME_BYPASS_TTL_MS;
    const correlationId = crypto.randomUUID();
    let cachedRuleId = null;
    const bypassRuleId = await serializeBypassMutation(async () => {
        const bypasses = await getOneTimeBypass();
        const previous = bypasses[String(tabId)];
        if (previous && Number.isFinite(previous.expiresAt) && previous.expiresAt > Date.now()) {
            throw new Error("A one-time bypass is already active for this tab.");
        }
        if (previous) {
            await removeBypassRule(previous.ruleId, {
                tabId, url: previous.url, expiresAt: previous.expiresAt, reason: "replaced_expired_entry",
                correlationId: previous.correlationId, eventStage: "rule_installing"
            });
            delete bypasses[String(tabId)];
            await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses });
        }
        const sessionRules = await chrome.declarativeNetRequest.getSessionRules();
        const usedIds = new Set(sessionRules.map(rule => rule.id));
        let nextRuleId = 50000;
        while (usedIds.has(nextRuleId)) nextRuleId += 1;
        const bypassRule = createTabBypassRule(nextRuleId, tabId, normalized);
        if (!bypassRule) throw new Error("Could not create a safe one-time bypass.");
        const fingerprint = await bypassUrlFingerprint(normalized);
        const cachedRules = await chrome.declarativeNetRequest.getDynamicRules();
        const cachedRule = cachedRules.find(rule => ruleMatchesUrl(rule, normalized));
        cachedRuleId = cachedRule?.id ?? null;
        if (cachedRule && bypassRule.priority <= cachedRule.priority) {
            throw new Error("The exact tab-scoped allow rule cannot take precedence over the cached threat rule.");
        }
        await diagnostic("bypass_rule_installing", {
            rule_id: nextRuleId, cached_rule_id: cachedRule?.id, tab_id: tabId,
            correlation_id: correlationId, navigation_generation: null, event_stage: "rule_installing",
            url_fingerprint: fingerprint, expires_at: expiresAt, priority: bypassRule.priority,
            action_type: bypassRule.action.type, resource_types: bypassRule.condition.resourceTypes.join(","),
            tab_ids: bypassRule.condition.tabIds.join(",")
        });
        await chrome.declarativeNetRequest.updateSessionRules({ addRules: [bypassRule] });
        try {
            const installed = (await chrome.declarativeNetRequest.getSessionRules()).find(rule => rule.id === nextRuleId);
            if (!installed || installed.priority !== bypassRule.priority || installed.action.type !== "allow" ||
                installed.condition.regexFilter !== bypassRule.condition.regexFilter ||
                installed.condition.resourceTypes?.length !== 1 || installed.condition.resourceTypes[0] !== "main_frame" ||
                installed.condition.tabIds?.length !== 1 || installed.condition.tabIds[0] !== tabId ||
                !ruleMatchesUrl(installed, normalized)) {
                throw new Error("Chrome did not acknowledge the exact tab-scoped bypass rule.");
            }
            await diagnostic("bypass_rule_installed", {
                rule_id: installed.id, cached_rule_id: cachedRule?.id, tab_id: tabId,
                correlation_id: correlationId, navigation_generation: null, event_stage: "rule_installed",
                url_fingerprint: fingerprint, expires_at: expiresAt, priority: installed.priority,
                action_type: installed.action.type, resource_types: installed.condition.resourceTypes.join(","),
                tab_ids: installed.condition.tabIds.join(","), result: "acknowledged"
            });
            const latest = await getOneTimeBypass();
            latest[String(tabId)] = { url: normalized, ruleId: nextRuleId, expiresAt, status: "pending", correlationId };
            await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: latest });
        } catch (error) {
            await removeBypassRule(nextRuleId, {
                tabId, url: normalized, expiresAt, reason: "install_failed", correlationId,
                eventStage: "rule_installing"
            }).catch(() => {});
            throw error;
        }
        return nextRuleId;
    });
    try {
        scheduleBypassExpiry(tabId, expiresAt);
        const acknowledgedRule = (await chrome.declarativeNetRequest.getSessionRules()).find(rule => rule.id === bypassRuleId);
        if (!acknowledgedRule || acknowledgedRule.action.type !== "allow" ||
            acknowledgedRule.condition.tabIds?.length !== 1 || acknowledgedRule.condition.tabIds[0] !== tabId ||
            acknowledgedRule.condition.resourceTypes?.length !== 1 || acknowledgedRule.condition.resourceTypes[0] !== "main_frame" ||
            !ruleMatchesUrl(acknowledgedRule, normalized)) {
            throw new Error("The exact one-time bypass rule is no longer installed.");
        }
        const dynamicRulesBeforeNavigation = await chrome.declarativeNetRequest.getDynamicRules();
        const cachedRuleStillPresent = cachedRuleId === null || dynamicRulesBeforeNavigation.some(rule => rule.id === cachedRuleId && ruleMatchesUrl(rule, normalized));
        await diagnostic("bypass_rule_ready_for_navigation", {
            rule_id: bypassRuleId, tab_id: tabId, url_fingerprint: await bypassUrlFingerprint(normalized),
            correlation_id: correlationId, navigation_generation: null, event_stage: "rule_ready",
            expires_at: expiresAt, result: "acknowledged", cached_rule_id: cachedRuleId ?? undefined
        });
        if (!acknowledgedRule || !cachedRuleStillPresent) {
            throw new Error("Threat protection rules changed before the confirmed navigation could start.");
        }
        await diagnostic("bypass_navigation_stage", {
            correlation_id: correlationId, tab_id: tabId, navigation_generation: null, rule_id: bypassRuleId,
            url_fingerprint: await bypassUrlFingerprint(normalized), expires_at: expiresAt,
            event_stage: "tabs_update_called", result: "requested"
        });
        await chrome.tabs.update(tabId, { url: normalized });
        await diagnostic("bypass_navigation_stage", {
            correlation_id: correlationId, tab_id: tabId, navigation_generation: null, rule_id: bypassRuleId,
            url_fingerprint: await bypassUrlFingerprint(normalized), expires_at: expiresAt,
            event_stage: "tabs_update_returned", result: "resolved"
        });
    } catch (error) {
        await serializeBypassMutation(async () => {
            const bypasses = await getOneTimeBypass();
            if (bypasses[String(tabId)]?.ruleId === bypassRuleId) {
                delete bypasses[String(tabId)];
                await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses });
            }
            await removeBypassRule(bypassRuleId, {
                tabId, url: normalized, expiresAt, reason: "tab_update_failed", correlationId,
                eventStage: "tabs_update_called"
            });
            await chrome.alarms.clear(bypassExpiryAlarmName(tabId));
        });
        throw error;
    }
}

// Handle the Continue Anyway button on the blocked page.
chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {
        if (["AUTH_LOGIN", "AUTH_LOGOUT", "AUTH_STATUS"].includes(message?.type)) {
            handleAuthMessage(message, sender).then(sendResponse, error => sendResponse({ success: false, error: error.message || "Account action failed." }));
            return true;
        }
        if (message?.type === "CREATE_CHECK_BEFORE") {
            createCheckBeforeTab(message.targetUrl, sender).then(sendResponse, error => sendResponse({ success: false, error: error.message || "Could not start the destination check." }));
            return true;
        }
        if (message?.type === "START_CHECK_BEFORE") {
            startCheckBefore(message.reference, sender).then(sendResponse, error => sendResponse({ success: false, status: "unknown", error: error.message || "The destination has not been opened." }));
            return true;
        }
        if (message?.type === "GET_CHECK_BEFORE") {
            getCheckBeforeStatus(message.reference, sender).then(sendResponse, () => sendResponse({ success: false }));
            return true;
        }
        if (message?.type === "GET_CHECK_BEFORE_WARNING") {
            getCheckBeforeWarning(message.reference, sender).then(sendResponse, () => sendResponse({ success: false }));
            return true;
        }
        if (message?.type === "CANCEL_CHECK_BEFORE") {
            cancelCheckBefore(message.reference, sender).then(removed => sendResponse({ success: removed }), () => sendResponse({ success: false }));
            return true;
        }
        if (message?.type === "LEAVE_CHECK_BEFORE") {
            leaveCheckBefore(message.reference, sender).then(removed => sendResponse({ success: removed }), () => sendResponse({ success: false }));
            return true;
        }
        if (message?.type === "ALLOW_CHECK_BEFORE_ONCE") {
            (async () => {
                const record = await authorizeCheckBeforeMessage(sender, message.reference, "/blocked/blocked.html", "checkBefore");
                if (!record || record.status !== "threat") throw new Error("This check-before warning is invalid or expired.");
                await allowOnce(sender.tab.id, record.targetUrl, record.ruleId, sender, message.reference);
                return { success: true };
            })().then(sendResponse, error => sendResponse({ success: false, error: error.message || "Could not open the website." }));
            return true;
        }
        if (message?.type === "RUN_DNR_INTEGRATION_TEST") {
            startDeveloperTest(sender).then(sendResponse, error => sendResponse({ success: false, error: error.message || "Could not start developer test." }));
            return true;
        }
        if (message?.type === "GET_DNR_TEST_STATUS" || message?.type === "CLEANUP_DNR_TEST") {
            finishDeveloperTest(sender, message.token).then(async state => {
                if (!state) return { success: false };
                if (message.type === "CLEANUP_DNR_TEST") {
                    await cleanupDeveloperTest(state);
                    if (sender.tab?.id !== undefined) await chrome.tabs.remove(sender.tab.id).catch(() => {});
                    return { success: true };
                }
                return { success: true, status: state.status, ruleRemoved: state.ruleRemoved === true };
            }).then(sendResponse, () => sendResponse({ success: false }));
            return true;
        }
        if (message?.type === "GET_BLOCKED_THREAT") {
            const tabId = sender.tab?.id;
            const ruleId = Number(message.ruleId);
            let authorized = false;
            try {
                const warningPage = new URL(sender.tab?.url || "");
                authorized = sender.id === chrome.runtime.id &&
                    warningPage.protocol === "chrome-extension:" &&
                    warningPage.pathname.endsWith("/blocked/blocked.html") &&
                    warningPage.searchParams.get("ruleId") === String(ruleId);
            } catch { /* Reject malformed sender URLs. */ }
            if (!authorized || tabId === undefined || !Number.isInteger(ruleId)) {
                sendResponse({ success: false });
                return;
            }
            findThreatForRule(ruleId).then(threat => {
                if (threat?.scan_reference) void reportSecurityOutcome(threat.scan_reference, "block");
                sendResponse({ success: Boolean(threat), threat });
            });
            return true;
        }

        if (!message || message.type !== "ALLOW_ONCE") {
            return;
        }

        const tabId = sender.tab?.id;
        const targetUrl = message.url;

        if (
            tabId === undefined ||
            typeof targetUrl !== "string" ||
            !targetUrl
        ) {
            sendResponse({
                success: false,
                error: "Invalid tab or URL."
            });

            return;
        }

        allowOnce(tabId, targetUrl, message.ruleId, sender).then(
            () => sendResponse({ success: true }),
            error => sendResponse({ success: false, error: error.message || "Could not open the website." })
        );

        return true;
    }
);

/* --------------------------------
   SAVE RESULT FOR THE POPUP
-------------------------------- */

async function saveTabResult(tabId, result) {
    if (tabId === undefined || tabId === null || !result) {
        return;
    }

    try {
        const stored = await chrome.storage.local.get(
            "spotFakeResults"
        );

        const results = stored.spotFakeResults || {};

        results[String(tabId)] = {
            allowed: result.allowed === true,
            risk_level: ["LOW", "MEDIUM", "HIGH", "UNKNOWN"].includes(result.risk_level) ? result.risk_level : "UNKNOWN",
            ...(Number.isFinite(result.risk_points) ? { risk_points: result.risk_points } : {}),
            ...(Number.isFinite(result.phishing_probability) ? { phishing_probability: result.phishing_probability } : {}),
            reasons: Array.isArray(result.reasons) ? result.reasons.filter(reason => typeof reason === "string").slice(0, 10).map(reason => reason.slice(0, 300)) : [],
            checked_at: new Date().toISOString()
        };

        await chrome.storage.local.set({
            spotFakeResults: results
        });
    } catch (error) {
        console.error(
            "[Spot the Fake] Could not save tab result:",
            error
        );
    }
}

/* --------------------------------
   URL HELPERS
-------------------------------- */

function isIgnoredBrowserURL(url) {
    return (
        url.startsWith("chrome://") ||
        url.startsWith("chrome-extension://") ||
        url.startsWith("about:") ||
        url.startsWith("edge://")
    );
}

function isLocalDevelopmentURL(url) {
    return isTrustedLoopbackUrl(url);
}

async function excludePrivateDestination(url) {
    if (classifyDestination(url) !== "private-network") return false;
    const settings = await chrome.storage.sync.get("spotFakeExcludePrivateNetworks");
    return settings.spotFakeExcludePrivateNetworks === true;
}

async function showThreatPage(tabId, url, ruleId, token, correlationId = undefined, source = "cached_threat") {
    // Remote analysis is asynchronous and cannot hold a Chrome navigation.
    // The original request may already have failed (for example, DNS for a
    // reserved .invalid test host), so tabs.get().url is not a reliable test
    // that the assessed navigation is still current. The navigation token is
    // advanced synchronously by every main-frame onBeforeNavigate event.
    if (!navigation.claimRedirect(tabId, url, token)) return;
    await diagnostic(source === "cached_threat" ? "cached_threat_redirect_attempted" : "threat_warning_redirect_attempted", {
        url, rule_id: ruleId, tab_id: tabId, navigation_generation: token,
        correlation_id: correlationId, event_stage: "warning_redirect", source, result: "claimed"
    });
    try {
        await chrome.tabs.update(tabId, {
            url: chrome.runtime.getURL(`blocked/blocked.html?ruleId=${encodeURIComponent(ruleId)}`)
        });
    } catch (error) {
        navigation.releaseRedirect(tabId, token);
        throw error;
    }
    await diagnostic("warning_page_redirected", {
        url, rule_id: ruleId, tab_id: tabId, navigation_generation: token,
        correlation_id: correlationId, event_stage: "warning_redirect", source, result: "redirected"
    });
}

async function showTransientThreatPage(tabId, url, result, token) {
    if (!navigation.claimRedirect(tabId, url, token)) return;
    const query = new URLSearchParams({
        url: sanitizeUrlForDisplay(url),
        level: "HIGH",
        score: String(result.risk_points),
        reasons: JSON.stringify(result.reasons.filter(reason => typeof reason === "string").slice(0, 10))
    });
    try {
        await chrome.tabs.update(tabId, {
            url: chrome.runtime.getURL(`blocked/blocked.html?${query}`)
        });
    } catch (error) {
        navigation.releaseRedirect(tabId, token);
        throw error;
    }
    if (result.scan_reference) void reportSecurityOutcome(result.scan_reference, "warning");
    await diagnostic("warning_page_redirected", { url, risk_level: "HIGH", risk_points: result.risk_points, source: "transient_high_confidence" });
}

/* --------------------------------
   URL-LEVEL CHECK
-------------------------------- */

chrome.webNavigation.onBeforeNavigate.addListener(
    async (details) => {
        // Only inspect the main frame.
        if (details.frameId !== 0) {
            return;
        }

        const url = details.url;
        const tabId = details.tabId;
        // Chrome can report a repeated onBeforeNavigate for a single accepted
        // main-frame load. Keep only the exact tab/URL acceptance briefly so
        // that this duplicate does not fall through to the cached redirect.
        // A committed document or a different destination is never continued.
        const previousAcceptance = navigation.bypassAcceptanceFor(tabId, url);
        const acceptedContinuation = navigation.isBypassNavigationInFlight(tabId, url);
        const navigationToken = navigation.begin(tabId, url);
        let navigationCorrelationId = acceptedContinuation ? previousAcceptance?.correlationId : crypto.randomUUID();
        if (acceptedContinuation && navigation.continueBypassNavigation(tabId, url, navigationToken)) {
            await diagnostic("bypass_navigation_stage", {
                tab_id: tabId, navigation_generation: navigationToken, rule_id: previousAcceptance?.ruleId,
                correlation_id: previousAcceptance?.correlationId, event_stage: "on_before_navigate_received",
                url_fingerprint: await bypassUrlFingerprint(url), expires_at: previousAcceptance?.expiresAt, result: "received"
            });
            await logBypassRulePresence({
                tabId, url, ruleId: previousAcceptance?.ruleId, correlationId: previousAcceptance?.correlationId,
                navigationGeneration: navigationToken, expiresAt: previousAcceptance?.expiresAt,
                eventStage: "allow_rule_status_on_duplicate"
            });
            await diagnostic("bypass_navigation_continued", {
                tab_id: tabId, navigation_generation: navigationToken, rule_id: previousAcceptance?.ruleId,
                correlation_id: previousAcceptance?.correlationId, event_stage: "on_before_navigate",
                url_fingerprint: await bypassUrlFingerprint(url), expires_at: previousAcceptance?.expiresAt,
                result: "duplicate_in_flight"
            });
            return;
        }
        // Advance the generation synchronously before any storage read. On a
        // service-worker restart, restore only a still-valid exact-tab/URL
        // claim, and discard this result if a newer navigation superseded it.
        const storedContinuation = await hasStoredBypassNavigationInFlight(tabId, url).catch(() => false);
        if (!navigation.isCurrent(tabId, url, navigationToken)) return;
        if (storedContinuation && navigation.markBypassAccepted(tabId, url, navigationToken, storedContinuation)) {
            navigationCorrelationId = storedContinuation.correlationId || navigationCorrelationId;
            await diagnostic("bypass_navigation_stage", {
                tab_id: tabId, navigation_generation: navigationToken, rule_id: storedContinuation.ruleId,
                correlation_id: storedContinuation.correlationId, event_stage: "on_before_navigate_received",
                url_fingerprint: await bypassUrlFingerprint(url), expires_at: storedContinuation.expiresAt, result: "received"
            });
            await logBypassRulePresence({
                tabId, url, ruleId: storedContinuation.ruleId, correlationId: storedContinuation.correlationId,
                navigationGeneration: navigationToken, expiresAt: storedContinuation.expiresAt,
                eventStage: "allow_rule_status_on_restart"
            });
            await diagnostic("bypass_navigation_continued", {
                tab_id: tabId, navigation_generation: navigationToken, rule_id: storedContinuation.ruleId,
                correlation_id: storedContinuation.correlationId, event_stage: "on_before_navigate",
                url_fingerprint: await bypassUrlFingerprint(url), expires_at: storedContinuation.expiresAt,
                result: "restored_in_flight"
            });
            return;
        }
        const acceptanceToClear = navigation.bypassAcceptanceFor(tabId);
        navigation.clearBypassAccepted(tabId);
        if (acceptanceToClear) {
            void bypassUrlFingerprint(acceptanceToClear.url).then(url_fingerprint => diagnostic("bypass_navigation_stage", {
                tab_id: tabId, navigation_generation: navigationToken, rule_id: acceptanceToClear.ruleId,
                correlation_id: acceptanceToClear.correlationId, url_fingerprint,
                event_stage: "accepted_document_marker_cleared", result: "new_main_frame_navigation"
            }));
        }
        void clearStoredAcceptedBypassDocument(tabId, { navigationGeneration: navigationToken }).catch(() => {});
        committedDocuments.delete(tabId);
        pageSignalVersions.delete(tabId);
        const checkBeforeAllowed = await handleCheckBeforeNavigation(tabId, url).catch(() => false);
        if (!navigation.isCurrent(tabId, url, navigationToken)) return;

        // This exact URL has already passed the explicit check-before gate.
        // Redirects to any different URL are assessed below as new navigations.
        if (checkBeforeAllowed) return;
        const pendingBypass = (await getOneTimeBypass())[String(tabId)];
        if (!navigation.isCurrent(tabId, url, navigationToken)) return;
        const pendingForThisNavigation = pendingBypass?.status === "pending" && pendingBypass.url === normalizeThreatUrl(url)
            ? pendingBypass : null;
        const eventCorrelationId = pendingForThisNavigation?.correlationId || navigationCorrelationId;
        await diagnostic("bypass_navigation_stage", {
            tab_id: tabId, navigation_generation: navigationToken, rule_id: pendingForThisNavigation?.ruleId,
            correlation_id: eventCorrelationId, event_stage: "on_before_navigate_received",
            url_fingerprint: pendingForThisNavigation ? await bypassUrlFingerprint(url) : undefined,
            expires_at: pendingForThisNavigation?.expiresAt,
            result: "received"
        });
        if (pendingForThisNavigation) {
            await logBypassRulePresence({
                tabId, url, ruleId: pendingForThisNavigation.ruleId, correlationId: eventCorrelationId,
                navigationGeneration: navigationToken, expiresAt: pendingForThisNavigation.expiresAt,
                eventStage: "allow_rule_status_on_navigation"
            });
        }
        await diagnostic("navigation_detected", {
            url, tab_id: tabId, navigation_generation: navigationToken,
            correlation_id: eventCorrelationId, rule_id: pendingForThisNavigation?.ruleId,
            event_stage: "on_before_navigate", result: "detected"
        });

        // Ignore browser and extension pages.
        if (isIgnoredBrowserURL(url)) {
            return;
        }

        const developerTest = await getDeveloperTest();
        if (developerTest?.tabId === tabId && developerTest.targetUrl === normalizeThreatUrl(url)) return;

        // Always trust only canonical loopback destinations and never send
        // these URLs to the remote detector or retain them in threat storage.
        if (isLocalDevelopmentURL(url)) {
            await mutateThreatCache(() => false);
            await saveTabResult(tabId, {
                allowed: true,
                risk_score: 0,
                risk_level: "LOW",
                risk_points: 0,
                phishing_probability: 0,
                reasons: ["Local loopback destinations are excluded from remote phishing analysis."]
            });
            return;
        }

        if (await excludePrivateDestination(url)) {
            await mutateThreatCache(() => false);
            return;
        }

        // If the user confirmed this exact URL, do not block it.
        const userAllowed = await consumeOneTimeBypass(tabId, url);

        if (userAllowed) {
            return;
        }

        const normalized = normalizeThreatUrl(url);
        if (!normalized) return;

        const cachedThreats = await mutateThreatCache(() => false);
        if (!navigation.isCurrent(tabId, url, navigationToken)) return;
        const cached = cachedThreats[normalized] || Object.values(cachedThreats).find(item =>
            item.kind === "domain" && (() => {
                try { const host = new URL(normalized).hostname.toLowerCase(); return host === item.url || host.endsWith(`.${item.url}`); }
                catch { return false; }
            })()
        );
        if (cached) {
            const rules = await refreshBlockingRules(cachedThreats);
            const rule = rules.find(item => ruleMatchesUrl(item, normalized));
            if (rule && navigation.isCurrent(tabId, url, navigationToken)) await showThreatPage(tabId, url, rule.id, navigationToken, eventCorrelationId);
            return;
        }

        try {
            const now = Date.now();
            const analysisKey = sanitizeUrlForAnalysis(normalized) || normalized;
            let result = recentResults.get(analysisKey);
            if (!result || result.expiresAt <= now || result.value.error) {
                await diagnostic("analysis_submitted", {
                    url, tab_id: tabId, navigation_generation: navigationToken, correlation_id: eventCorrelationId,
                    event_stage: "url_precheck_submitted", endpoint: "/api/v1/precheck", source: "url_precheck"
                });
                result = await navigation.dedupe(analysisKey, () => checkURL(normalized));
                await diagnostic("backend_response_received", {
                    tab_id: tabId, navigation_generation: navigationToken, correlation_id: eventCorrelationId,
                    event_stage: "url_precheck_response", risk_level: result.risk_level,
                    risk_points: result.risk_points, phishing_probability: result.phishing_probability,
                    result: result.error ? "unknown" : "received", source: "url_precheck"
                });
                if (!result.error) {
                    for (const [key, item] of recentResults) {
                        if (item.expiresAt <= now) recentResults.delete(key);
                    }
                    if (recentResults.size >= 500) recentResults.delete(recentResults.keys().next().value);
                    recentResults.set(analysisKey, { value: result, expiresAt: Date.now() + RESULT_CACHE_MS });
                }
            } else {
                result = result.value;
            }

            // An API response for an earlier navigation must never block
            // whatever the user has since opened in this tab.
            if (!navigation.isCurrent(tabId, url, navigationToken)) {
                return;
            }

            await saveTabResult(tabId, result);

            const confirmed = isConfirmedThreat(result);
            await diagnostic("risk_decision", {
                url,
                tab_id: tabId, navigation_generation: navigationToken,
                correlation_id: eventCorrelationId,
                rule_id: pendingForThisNavigation?.ruleId, event_stage: "url_precheck_result", source: "url_precheck",
                risk_level: result.risk_level,
                risk_points: result.risk_points,
                phishing_probability: result.phishing_probability,
                decision: result.error ? "unknown" : confirmed ? "confirmed_threat" : "allowed_or_uncertain"
            });

            await addConfirmedDomains(result);
            if (confirmed) {
                try {
                    const threat = await addThreat(normalized, result, {
                        tabId, navigationGeneration: navigationToken, correlationId: eventCorrelationId
                    });
                    if (threat) await showThreatPage(tabId, url, threat.rule_id, navigationToken, eventCorrelationId, "confirmed_threat");
                    else await showTransientThreatPage(tabId, url, result, navigationToken);
                } catch (error) {
                    console.error("[Spot the Fake] Could not persist DNR threat rule:", error);
                    await showTransientThreatPage(tabId, url, result, navigationToken);
                }
            }
        } catch (error) {
            console.error(
                "[Spot the Fake] URL precheck failed:",
                error
            );
        }
    }
);

/* --------------------------------
   PAGE-LEVEL ANALYSIS MESSAGES
-------------------------------- */

chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {
        // Support both message names:
        // - SPOT_THE_FAKE_PAGE_SIGNALS: used by content.js
        // - PAGE_ANALYSIS: older message name
        if (
            !message ||
            ![
                "SPOT_THE_FAKE_PAGE_SIGNALS",
                "PAGE_ANALYSIS"
            ].includes(message.type)
        ) {
            return;
        }

        const tabId = sender.tab?.id;

        if (tabId === undefined || tabId === null) {
            console.warn(
                "[Spot the Fake] Page analysis message has no valid tab."
            );

            sendResponse({
                received: false,
                error: "Missing tab"
            });

            return;
        }

        const url = sender.tab?.url || "";

        const signals = message.signals;
        const pageSignalVersion = (pageSignalVersions.get(tabId) || 0) + 1;
        pageSignalVersions.set(tabId, pageSignalVersion);
        const navigationToken = navigation.tokenFor(tabId, url);
        if (navigationToken !== undefined &&
            navigation.isBypassAccepted(tabId, url, navigationToken, sender.documentId)) {
            sendResponse({ received: true, bypassed: true });
            return;
        }
        const committedDocumentId = committedDocuments.get(tabId);
        if (sender.documentId && committedDocumentId && sender.documentId !== committedDocumentId) {
            sendResponse({ received: false, error: "Stale document" });
            return;
        }

        if (!url || isIgnoredBrowserURL(url)) {
            sendResponse({
                received: false,
                error: "Ignored URL"
            });

            return;
        }

        if (isTrustedLoopbackUrl(url)) {
            sendResponse({ received: true, skipped: "loopback" });
            return;
        }

        diagnostic("navigation_detected", { url, source: "page_signals" });

        if (
            !signals ||
            typeof signals !== "object" ||
            Array.isArray(signals)
        ) {
            console.warn(
                "[Spot the Fake] Invalid page signals:",
                signals
            );

            sendResponse({
                received: false,
                error: "Invalid page signals"
            });

            return;
        }

        // Analyze page signals asynchronously.
        const normalized = normalizeThreatUrl(url);
        if (!normalized) return;
        if (navigationToken === undefined) return;
        // Acknowledge immediately, then check the user's private-network
        // exclusion before any request reaches the backend.
        sendResponse({ received: true });
        excludePrivateDestination(url).then(async excluded => {
            if (excluded || await isBypassProtectedDocument(tabId, url, navigationToken, sender.documentId)) return null;
            return navigation.dedupe(`page:${normalized}:${JSON.stringify(signals)}`, () => analyzePageSignals(normalized, signals));
        })
            .then(async (result) => {
                if (!result) return;
                if (!navigation.isCurrent(tabId, url, navigationToken) || pageSignalVersions.get(tabId) !== pageSignalVersion) {
                    return;
                }
                if (await isBypassProtectedDocument(tabId, url, navigationToken, sender.documentId)) return;

                await diagnostic("risk_decision", { url, risk_level: result.risk_level, risk_points: result.risk_points, phishing_probability: result.phishing_probability, decision: isConfirmedThreat(result) ? "confirmed_threat" : "allowed_or_uncertain", source: "page_analysis" });

                await saveTabResult(tabId, result);

                if (!result || result.error) {
                    console.warn(
                        "[Spot the Fake] Page analysis returned an error."
                    );

                    return;
                }

                await addConfirmedDomains(result);
                if (isConfirmedThreat(result)) {
                    try {
                        const threat = await addThreat(url, result);
                        if (await isBypassProtectedDocument(tabId, url, navigationToken, sender.documentId)) return;
                        if (threat) await showThreatPage(tabId, url, threat.rule_id, navigationToken, undefined, "page_analysis");
                        else await showTransientThreatPage(tabId, url, result, navigationToken);
                    } catch (error) {
                        console.error("[Spot the Fake] Could not persist DNR threat rule:", error);
                        await showTransientThreatPage(tabId, url, result, navigationToken);
                    }
                }
            })
            .catch((error) => {
                console.error(
                    "[Spot the Fake] Page-level analysis failed:",
                    error
                );
            });

        return;
    }
);

/* --------------------------------
   CLEAN UP WHEN A TAB CLOSES
-------------------------------- */

chrome.tabs.onRemoved.addListener(async (tabId) => {
    const acceptanceToClear = navigation.bypassAcceptanceFor(tabId);
    navigation.clear(tabId);
    if (acceptanceToClear) {
        void bypassUrlFingerprint(acceptanceToClear.url).then(url_fingerprint => diagnostic("bypass_navigation_stage", {
            tab_id: tabId, navigation_generation: acceptanceToClear.token, rule_id: acceptanceToClear.ruleId,
            correlation_id: acceptanceToClear.correlationId, url_fingerprint,
            event_stage: "accepted_document_marker_cleared", result: "tab_closed"
        }));
    }
    committedDocuments.delete(tabId);
    pageSignalVersions.delete(tabId);
    try {
        const checkBeforeRecords = await getCheckBeforeRecords();
        const remainingCheckBeforeRecords = removeCheckBeforeRecordsForTab(checkBeforeRecords, tabId);
        for (const reference of Object.keys(checkBeforeRecords)) {
            if (!Object.hasOwn(remainingCheckBeforeRecords, reference)) checkBeforeStartClaims.release(reference);
        }
        await chrome.storage.session.set({ [CHECK_BEFORE_KEY]: remainingCheckBeforeRecords });
        const devTest = await getDeveloperTest();
        if (devTest?.tabId === tabId) await cleanupDeveloperTest(devTest);
        // Remove popup result.
        const stored = await chrome.storage.local.get(
            "spotFakeResults"
        );

        const results = stored.spotFakeResults || {};

        delete results[String(tabId)];

        await chrome.storage.local.set({
            spotFakeResults: results
        });

        // Remove any override for the closed tab.
        await serializeBypassMutation(async () => {
            const bypasses = await getOneTimeBypass();
            const activeBypass = bypasses[String(tabId)];
            try {
                await removeBypassRule(activeBypass?.ruleId, {
                    tabId, url: activeBypass?.url, expiresAt: activeBypass?.expiresAt, reason: "tab_closed",
                    correlationId: activeBypass?.correlationId, eventStage: "tab_closed"
                });
            } catch (error) {
                if (Number.isFinite(activeBypass?.expiresAt)) scheduleBypassExpiry(tabId, Date.now() + 30_000);
                throw error;
            }
            delete bypasses[String(tabId)];
            await chrome.storage.session.set({ [BYPASS_STORAGE_KEY]: bypasses });
            await chrome.alarms.clear(bypassExpiryAlarmName(tabId));
        });
        await acceptedBypassMutationQueue;
        const acceptedTask = acceptedBypassMutationQueue.then(async () => {
            const acceptedStored = await chrome.storage.session.get(ACCEPTED_BYPASS_STORAGE_KEY);
            const acceptedDocuments = acceptedStored[ACCEPTED_BYPASS_STORAGE_KEY] && typeof acceptedStored[ACCEPTED_BYPASS_STORAGE_KEY] === "object"
                ? { ...acceptedStored[ACCEPTED_BYPASS_STORAGE_KEY] } : {};
            delete acceptedDocuments[String(tabId)];
            await chrome.storage.session.set({ [ACCEPTED_BYPASS_STORAGE_KEY]: acceptedDocuments });
        });
        acceptedBypassMutationQueue = acceptedTask.catch(() => {});
        await acceptedTask;
    } catch (error) {
        console.error(
            "[Spot the Fake] Could not clean up closed tab data:",
            error
        );
    }
});
