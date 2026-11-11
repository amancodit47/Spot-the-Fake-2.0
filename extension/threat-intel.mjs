import { hasSensitiveUrlData } from "./url-privacy.mjs";

export const THREAT_CACHE_KEY = "spotFakeThreatIntel";
export const THREAT_RULE_START = 10000;
export const THREAT_RULE_END = 49999;
export const THREAT_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const MAX_THREATS = 1000;
export const ONE_TIME_BYPASS_TTL_MS = 60 * 1000;

export function pruneOneTimeBypasses(bypasses, now = Date.now()) {
    const active = {};
    const expiredRuleIds = [];
    for (const [tab, bypass] of Object.entries(bypasses || {})) {
        const tabId = Number(tab);
        const valid = Number.isInteger(tabId) && tabId >= 0 && bypass &&
            normalizeThreatUrl(bypass.url) === bypass.url && Number.isInteger(bypass.ruleId) &&
            Number.isFinite(bypass.expiresAt) && bypass.expiresAt > now;
        if (valid) active[tab] = bypass;
        else if (Number.isInteger(bypass?.ruleId)) expiredRuleIds.push(bypass.ruleId);
    }
    return { active, expiredRuleIds };
}

function isLoopbackHost(hostname) {
    const host = hostname.toLowerCase();
    if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*localhost\.?$/.test(host)) return true;
    const octets = ipv4Octets(host);
    return (octets && octets[0] === 127) || classifyIPv6(host) === "loopback";
}

function ipv4Octets(hostname) {
    const match = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.?$/);
    if (!match) return null;
    const octets = match.slice(1).map(Number);
    return octets.every(value => value <= 255) ? octets : null;
}

function classifyIPv6(hostname) {
    if (!hostname.startsWith("[") || !hostname.endsWith("]")) return null;
    const address = hostname.slice(1, -1).toLowerCase();
    const halves = address.split("::");
    if (halves.length > 2) return null;
    const parseHalf = part => part ? part.split(":").map(piece => /^[0-9a-f]{1,4}$/.test(piece) ? parseInt(piece, 16) : NaN) : [];
    const left = parseHalf(halves[0]);
    const right = parseHalf(halves[1] || "");
    let words = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill(0), ...right] : left;
    if (words.length !== 8 || words.some(value => !Number.isInteger(value))) return null;
    if (words.slice(0, 5).every(value => value === 0) && words[5] === 0xffff) {
        const octets = [words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255];
        if (octets[0] === 127) return "loopback";
        if (octets[0] === 10 || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
            (octets[0] === 192 && octets[1] === 168) ||
            (octets[0] === 169 && octets[1] === 254)) return "private-network";
        return "public";
    }
    if (words.slice(0, 7).every(value => value === 0) && words[7] === 1) return "loopback";
    if ((words[0] & 0xfe00) === 0xfc00 || (words[0] & 0xffc0) === 0xfe80) return "private-network";
    return "public";
}

export function classifyDestination(value) {
    try {
        const url = new URL(value);
        if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return "invalid";
        const host = url.hostname.toLowerCase();
        if (isLoopbackHost(host)) return "loopback";
        const ipv6 = classifyIPv6(host);
        if (ipv6) return ipv6;
        const octets = ipv4Octets(host);
        if (octets) {
            if (octets[0] === 10 || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
                (octets[0] === 192 && octets[1] === 168) ||
                (octets[0] === 169 && octets[1] === 254)) return "private-network";
            return "public";
        }
        const dnsHost = host.endsWith(".") ? host.slice(0, -1) : host;
        if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(dnsHost)) return "invalid";
        return "public";
    } catch {
        return "invalid";
    }
}

export function isTrustedLoopbackUrl(value) {
    return classifyDestination(value) === "loopback";
}

export function normalizeThreatUrl(value) {
    try {
        const url = new URL(value);
        if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
        url.hash = "";
        return url.href;
    } catch {
        return null;
    }
}

export function isConfirmedThreat(result) {
    const probability = result?.phishing_probability;
    const points = result?.risk_points;
    return result?.error !== true && result?.allowed === false &&
        result?.risk_level === "HIGH" && typeof probability === "number" && Number.isFinite(probability) &&
        probability >= 0.95 && Number.isFinite(points) && points >= 6;
}

export function createThreatRecord(url, result, now = Date.now()) {
    const normalized = normalizeThreatUrl(url);
    if (!normalized || hasSensitiveUrlData(url) || isTrustedLoopbackUrl(normalized) || normalized.length > 1800 || !isConfirmedThreat(result)) return null;
    return {
        url: normalized,
        kind: "url",
        risk_level: "HIGH",
        risk_points: Number(result.risk_points),
        phishing_probability: Number(result.phishing_probability),
        ...(typeof result.scan_reference === "string" && /^[A-Za-z0-9_-]{40,64}$/.test(result.scan_reference)
            ? { scan_reference: result.scan_reference }
            : {}),
        reasons: Array.isArray(result.reasons)
            ? result.reasons.filter(reason => typeof reason === "string").slice(0, 10).map(reason => reason.slice(0, 300))
            : [],
        added_at: now,
        expires_at: now + THREAT_TTL_MS
    };
}

export function createDomainThreatRecord(domain, evidence, now = Date.now()) {
    const host = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (evidence?.confirmed !== true || typeof evidence.confidence !== "number" ||
        !Number.isFinite(evidence.confidence) || evidence.confidence < 0.99 ||
        typeof evidence.risk_points !== "number" || !Number.isFinite(evidence.risk_points) || evidence.risk_points < 8 ||
        isLoopbackHost(host) ||
        !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) return null;
    return {
        url: host,
        kind: "domain",
        risk_level: "HIGH",
        risk_points: Number(evidence.risk_points) || 0,
        ...(typeof evidence.scan_reference === "string" && /^[A-Za-z0-9_-]{40,64}$/.test(evidence.scan_reference)
            ? { scan_reference: evidence.scan_reference }
            : {}),
        phishing_probability: Number(evidence.phishing_probability) || 0,
        reasons: Array.isArray(evidence.reasons) ? evidence.reasons.filter(reason => typeof reason === "string").slice(0, 10).map(reason => reason.slice(0, 300)) : [],
        added_at: now,
        expires_at: now + THREAT_TTL_MS
    };
}

export function pruneThreats(threats, now = Date.now()) {
    const active = Object.values(threats || {})
        .filter(item => item && typeof item.url === "string" &&
            Number.isFinite(item.expires_at) && item.expires_at > now &&
            (item.kind === "domain"
                ? !isLoopbackHost(item.url) && /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(item.url)
                : item.kind === "url" && normalizeThreatUrl(item.url) === item.url && !hasSensitiveUrlData(item.url) && !isTrustedLoopbackUrl(item.url)))
        .sort((a, b) => b.added_at - a.added_at)
        .slice(0, MAX_THREATS);
    return Object.fromEntries(active.map(item => [item.url, item]));
}

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function ruleIdFor(value, usedIds) {
    let hash = 2166136261;
    for (const char of value) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619) >>> 0;
    const span = THREAT_RULE_END - THREAT_RULE_START + 1;
    let id = THREAT_RULE_START + (hash % span);
    while (usedIds.has(id)) id = id >= THREAT_RULE_END ? THREAT_RULE_START : id + 1;
    usedIds.add(id);
    return id;
}

export function createBlockingRules(threats, blockedPageUrl = "chrome-extension://unit.test/blocked/blocked.html") {
    const usedIds = new Set();
    return Object.values(pruneThreats(threats))
        .map(threat => {
            const normalized = threat.kind === "domain" ? threat.url : normalizeThreatUrl(threat.url);
            if (!normalized) return null;
            const id = ruleIdFor(`${threat.kind}:${normalized}`, usedIds);
            const regexFilter = threat.kind === "domain"
                ? `^https?://([^/]+\\.)?${escapeRegex(normalized)}(:[0-9]+)?(/|$)`
                : (() => { const url = new URL(normalized); return `^${escapeRegex(url.origin)}${escapeRegex(url.pathname + url.search)}$`; })();
            if (regexFilter.length > 2000) return null;
            return {
                id,
                priority: 100,
                action: {
                    type: "redirect",
                    redirect: { url: `${blockedPageUrl}?ruleId=${id}` }
                },
                condition: { regexFilter, isUrlFilterCaseSensitive: true, resourceTypes: ["main_frame"] }
            };
        })
        .filter(Boolean);
}

export function createTabBypassRule(id, tabId, url) {
    const normalized = normalizeThreatUrl(url);
    if (!Number.isInteger(id) || id < 1 || !Number.isInteger(tabId) || tabId < 0 || !normalized) return null;
    const parsed = new URL(normalized);
    return {
        id,
        priority: 200,
        action: { type: "allow" },
        condition: {
            regexFilter: `^${escapeRegex(parsed.origin)}${escapeRegex(parsed.pathname + parsed.search)}$`,
            isUrlFilterCaseSensitive: true,
            resourceTypes: ["main_frame"],
            tabIds: [tabId]
        }
    };
}

export function createDeveloperTestRule(id, tabId, targetUrl, warningUrl) {
    const normalized = normalizeThreatUrl(targetUrl);
    if (!Number.isInteger(id) || id < 1 || !Number.isInteger(tabId) || tabId < 0 || !normalized) return null;
    const parsed = new URL(normalized);
    if (!parsed.hostname.toLowerCase().endsWith(".invalid") || !warningUrl?.startsWith("chrome-extension://")) return null;
    const warning = new URL(warningUrl);
    return {
        id,
        priority: 1000,
        action: { type: "redirect", redirect: { url: warning.href } },
        condition: {
            regexFilter: `^${escapeRegex(parsed.origin)}${escapeRegex(parsed.pathname + parsed.search)}$`,
            isUrlFilterCaseSensitive: true,
            resourceTypes: ["main_frame"],
            tabIds: [tabId]
        }
    };
}

export function ruleMatchesUrl(rule, value) {
    const url = normalizeThreatUrl(value);
    if (!url || !rule?.condition?.regexFilter) return false;
    try { return new RegExp(rule.condition.regexFilter).test(url); }
    catch { return false; }
}

export function createRequestCoordinator() {
    const latest = new Map();
    const inflight = new Map();
    const redirectClaims = new Set();
    const acceptedBypasses = new Map();
    let nextToken = 1;
    return {
        begin(tabId, url) {
            const token = nextToken++;
            latest.set(tabId, { url, token });
            // A new navigation invalidates any redirect claim from the old one.
            for (const claim of redirectClaims) {
                if (claim.startsWith(`${tabId}:`)) redirectClaims.delete(claim);
            }
            return token;
        },
        isCurrent(tabId, url, token) {
            const current = latest.get(tabId);
            return current?.url === url && (token === undefined || current.token === token);
        },
        tokenFor(tabId, url) {
            const current = latest.get(tabId);
            return current?.url === url ? current.token : undefined;
        },
        currentFor(tabId) {
            const current = latest.get(tabId);
            return current ? { ...current } : null;
        },
        claimRedirect(tabId, url, token) {
            if (!this.isCurrent(tabId, url, token)) return false;
            const key = `${tabId}:${token}`;
            if (redirectClaims.has(key)) return false;
            redirectClaims.add(key);
            return true;
        },
        releaseRedirect(tabId, token) { redirectClaims.delete(`${tabId}:${token}`); },
        clear(tabId) {
            latest.delete(tabId);
            acceptedBypasses.delete(tabId);
            for (const claim of redirectClaims) {
                if (claim.startsWith(`${tabId}:`)) redirectClaims.delete(claim);
            }
        },
        markBypassAccepted(tabId, url, token, metadata = {}) {
            if (!this.isCurrent(tabId, url, token)) return false;
            acceptedBypasses.set(tabId, {
                url: normalizeThreatUrl(url), token, documentId: null,
                expiresAt: Math.min(Number.isFinite(metadata.expiresAt) ? metadata.expiresAt : Date.now() + 15_000, Date.now() + 15_000),
                correlationId: metadata.correlationId,
                ruleId: metadata.ruleId
            });
            return true;
        },
        bypassAcceptanceFor(tabId, url) {
            const accepted = acceptedBypasses.get(tabId);
            if (!accepted || (url !== undefined && accepted.url !== normalizeThreatUrl(url))) return null;
            return { ...accepted };
        },
        isBypassNavigationInFlight(tabId, url, now = Date.now()) {
            const accepted = acceptedBypasses.get(tabId);
            return Boolean(accepted && accepted.documentId === null && accepted.expiresAt > now &&
                accepted.url === normalizeThreatUrl(url));
        },
        continueBypassNavigation(tabId, url, token) {
            const accepted = acceptedBypasses.get(tabId);
            if (!accepted || accepted.documentId !== null || accepted.expiresAt <= Date.now() ||
                accepted.url !== normalizeThreatUrl(url) || !this.isCurrent(tabId, url, token)) return false;
            accepted.token = token;
            return true;
        },
        associateBypassDocument(tabId, url, documentId) {
            const accepted = acceptedBypasses.get(tabId);
            if (!accepted || accepted.expiresAt <= Date.now() || accepted.url !== normalizeThreatUrl(url) || typeof documentId !== "string") return false;
            accepted.documentId = documentId;
            return true;
        },
        isBypassAccepted(tabId, url, token, documentId) {
            const accepted = acceptedBypasses.get(tabId);
            if (!accepted || accepted.url !== normalizeThreatUrl(url)) return false;
            if (typeof documentId === "string" && accepted.documentId !== null) return accepted.documentId === documentId;
            return accepted.documentId !== null || accepted.expiresAt > Date.now() ? accepted.token === token : false;
        },
        clearBypassAccepted(tabId) { acceptedBypasses.delete(tabId); },
        async dedupe(key, operation) {
            if (inflight.has(key)) return inflight.get(key);
            const request = Promise.resolve().then(operation).finally(() => inflight.delete(key));
            inflight.set(key, request);
            return request;
        }
    };
}
