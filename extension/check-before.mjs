import { isConfirmedThreat } from "./threat-intel.mjs";

export const CHECK_BEFORE_KEY = "spotFakeCheckBeforeSessions";
export const CHECK_BEFORE_TTL_MS = 2 * 60 * 1000;
export const CHECK_BEFORE_MAX_TARGET_LENGTH = 4096;
export const CHECK_BEFORE_EXPIRED_MESSAGE = "This check expired because the extension was reloaded or its temporary session ended. The destination was not verified or opened. Submit it again from the popup.";

export function getCheckBeforeDisplayUrl(response) {
    return typeof response?.displayUrl === "string" && response.displayUrl.trim().length > 0
        ? response.displayUrl
        : "Destination unavailable";
}

export function createCheckBeforeStartClaims() {
    const claimed = new Set();
    return {
        claim(reference) {
            if (typeof reference !== "string" || !/^[0-9a-f-]{36}$/i.test(reference) || claimed.has(reference)) return false;
            claimed.add(reference);
            return true;
        },
        release(reference) { return claimed.delete(reference); },
        has(reference) { return claimed.has(reference); }
    };
}

export function normalizeCheckBeforeTarget(value) {
    if (typeof value !== "string" || value.length === 0 || value.length > CHECK_BEFORE_MAX_TARGET_LENGTH ||
        /[\u0000-\u001f\u007f]/.test(value)) return null;
    try {
        const parsed = new URL(value);
        if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) return null;
        const normalized = parsed.href;
        return normalized.length <= CHECK_BEFORE_MAX_TARGET_LENGTH ? normalized : null;
    } catch {
        return null;
    }
}

export function createCheckBeforeRecord(targetUrl, tabId, reference, now = Date.now()) {
    const normalized = normalizeCheckBeforeTarget(targetUrl);
    if (!normalized || !Number.isInteger(tabId) || tabId < 0 ||
        typeof reference !== "string" || !/^[0-9a-f-]{36}$/i.test(reference)) return null;
    return {
        reference,
        targetUrl: normalized,
        tabId,
        expiresAt: now + CHECK_BEFORE_TTL_MS,
        status: "pending"
    };
}

export function isCheckBeforeRecordValid(record, tabId, reference, now = Date.now()) {
    return Boolean(record && record.tabId === tabId && record.reference === reference &&
        Number.isFinite(record.expiresAt) && record.expiresAt > now &&
        normalizeCheckBeforeTarget(record.targetUrl) === record.targetUrl);
}

export function isCheckBeforeAssessmentCurrent(current, captured, tabId, reference, now = Date.now()) {
    return Boolean(current?.status === "checking" && captured?.status === "checking" &&
        isCheckBeforeRecordValid(current, tabId, reference, now) &&
        captured.tabId === tabId && captured.reference === reference &&
        captured.targetUrl === current.targetUrl && captured.expiresAt === current.expiresAt);
}

export function canIssueCheckBeforeNavigation(current, captured, context, now = Date.now()) {
    return Boolean(current?.status === "proceeding" && captured &&
        isCheckBeforeRecordValid(current, context?.tabId, context?.reference, now) &&
        current.targetUrl === captured.targetUrl && current.expiresAt === captured.expiresAt &&
        current.reference === captured.reference && captured.tabId === context?.tabId &&
        context?.gateUrl === context?.currentTabUrl && context?.navigationCurrent === true);
}

export function classifyCheckBeforeResult(result) {
    if (!result || typeof result !== "object" || result.error === true) return "unknown";
    if (result.allowed === true) return "allowed";
    if (isConfirmedThreat(result)) return "threat";
    return "unknown";
}

export function transitionCheckBefore(record, action, now = Date.now()) {
    if (!record || !Number.isFinite(record.expiresAt) || record.expiresAt <= now) return null;
    if (action === "start" && ["pending", "unknown"].includes(record.status)) {
        const retryable = { ...record };
        delete retryable.navigationClaimed;
        return { ...retryable, status: "checking" };
    }
    if (action === "interrupted" && record.status === "checking") return { ...record, status: "unknown" };
    if (["allowed", "threat", "unknown"].includes(action) && record.status === "checking") {
        return { ...record, status: action };
    }
    if (action === "unknown" && ["allowed", "proceeding"].includes(record.status)) return { ...record, status: "unknown" };
    if (action === "proceed" && record.status === "allowed") return { ...record, status: "proceeding" };
    return null;
}

export function consumeCheckBeforeProceed(record, tabId, url, now = Date.now()) {
    if (!isCheckBeforeRecordValid(record, tabId, record?.reference, now) || record.status !== "proceeding") {
        return { consumed: false, clear: Boolean(record && (!Number.isFinite(record.expiresAt) || record.expiresAt <= now)) };
    }
    const normalized = normalizeCheckBeforeTarget(url);
    return normalized === record.targetUrl
        ? { consumed: true, clear: true }
        : { consumed: false, clear: true };
}

export function removeCheckBeforeRecordsForTab(records, tabId) {
    const remaining = { ...(records || {}) };
    for (const [reference, record] of Object.entries(remaining)) {
        if (record?.tabId === tabId) delete remaining[reference];
    }
    return remaining;
}

export function pruneCheckBeforeRecords(records, now = Date.now()) {
    return Object.fromEntries(Object.entries(records || {})
        .filter(([reference, record]) => isCheckBeforeRecordValid(record, record?.tabId, reference, now)));
}

export function removeCheckBeforeRecord(records, reference, tabId) {
    const remaining = { ...(records || {}) };
    const record = remaining[reference];
    if (!record || (tabId !== undefined && record.tabId !== tabId)) return { records: remaining, removed: null };
    delete remaining[reference];
    return { records: remaining, removed: record };
}
