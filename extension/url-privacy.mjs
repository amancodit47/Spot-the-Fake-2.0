const SENSITIVE_QUERY_KEY = /(?:token|secret|session|auth|password|passwd|credential|csrf|nonce|signature|^sig$|^key$|^code$|^state$|email|phone|mobile|address|birth|dob|ssn|zip|postal|customer|account|user(?:name|id)?|member|profile)/i;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/i;
const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const JWT = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?$/;
const SECURITY_TERMS = ["login", "log-in", "signin", "sign-in", "verify", "verification", "password", "passwd", "account", "secure", "security", "update", "confirm", "confirmation", "payment", "pay", "bank", "banking", "wallet", "crypto", "credential", "credentials", "recover", "recovery", "unlock", "suspend", "suspended", "reward", "prize", "bonus", "urgent"];
const SEARCH_RESULT_PATHS = {
    "google.com": ["/search"],
    "www.google.com": ["/search"],
    "bing.com": ["/search"],
    "www.bing.com": ["/search"],
    "duckduckgo.com": ["/", "/html/"],
    "www.duckduckgo.com": ["/", "/html/"],
    "search.yahoo.com": ["/search"],
    "search.brave.com": ["/search"],
    "ecosia.org": ["/search"],
    "www.ecosia.org": ["/search"]
};

function looksOpaque(value) {
    const decoded = (() => { try { return decodeURIComponent(value); } catch { return value; } })();
    if (EMAIL.test(decoded) || UUID.test(decoded) || JWT.test(decoded)) return true;
    return decoded.length >= 24 && /^[a-z0-9_-]+$/i.test(decoded) && new Set(decoded.toLowerCase()).size >= 8;
}

function maskShape(value) {
    const hexRuns = [...value.matchAll(/0x[0-9a-f]+/gi)];
    const encodedRuns = [...value.matchAll(/%[0-9a-f]{2}/gi)];
    let masked = value.replace(/%([0-9a-f]{2})/gi, (_, hex) => `%${hex.replace(/[a-f]/gi, "a").replace(/[0-9]/g, "0")}`)
        .replace(/[a-z]/gi, "x")
        .replace(/[0-9]/g, "0");
    for (const match of hexRuns) {
        const safeHex = `0x${match[0].slice(2).replace(/[a-f]/gi, "a").replace(/[0-9]/g, "0")}`;
        masked = `${masked.slice(0, match.index)}${safeHex}${masked.slice(match.index + match[0].length)}`;
    }
    for (const match of encodedRuns) {
        const safeEncoded = `%${match[0].slice(1).replace(/[a-f]/gi, "a").replace(/[0-9]/g, "0")}`;
        masked = `${masked.slice(0, match.index)}${safeEncoded}${masked.slice(match.index + match[0].length)}`;
    }
    return masked;
}

function maskPreservingSecurityTerms(value) {
    const pattern = new RegExp(SECURITY_TERMS.slice().sort((a, b) => b.length - a.length).map(term => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi");
    let output = "";
    let cursor = 0;
    for (const match of value.matchAll(pattern)) {
        output += maskShape(value.slice(cursor, match.index)) + match[0].toLowerCase();
        cursor = match.index + match[0].length;
    }
    return output + maskShape(value.slice(cursor));
}

function decodedKey(key) {
    try { return decodeURIComponent(key.replace(/\+/g, " ")); }
    catch { return key; }
}

export function sanitizeUrlForAnalysis(value) {
    try {
        const url = new URL(value);
        if (!["http:", "https:"].includes(url.protocol)) return null;
        url.username = "";
        url.password = "";
        url.hash = "";

        const searchHost = url.hostname.toLowerCase().replace(/\.$/, "");
        if (SEARCH_RESULT_PATHS[searchHost]?.includes(url.pathname)) {
            // Search text is user intent. Keep the exact provider destination
            // and analyze the rendered page using bounded local signals only.
            url.search = "";
        }

        const pathname = url.pathname.split("/").map(segment => looksOpaque(segment) ? maskPreservingSecurityTerms(segment) : segment).join("/");
        url.pathname = pathname;
        if (url.search) {
            const safeQuery = url.search.slice(1).split("&").map(part => {
                const separator = part.indexOf("=");
                if (separator < 0) return part;
                const key = part.slice(0, separator);
                const valuePart = part.slice(separator + 1);
                if (SENSITIVE_QUERY_KEY.test(decodedKey(key)) || looksOpaque(valuePart)) return `${key}=${maskPreservingSecurityTerms(valuePart)}`;
                return part;
            }).join("&");
            url.search = safeQuery;
        }
        return url.href;
    } catch {
        return null;
    }
}

export function hasSensitiveUrlData(value) {
    try {
        const url = new URL(value);
        if (url.username || url.password || url.search || url.hash) return true;
        return url.pathname.split("/").some(looksOpaque);
    } catch {
        return true;
    }
}

export function sanitizeUrlForDisplay(value) {
    try {
        const url = new URL(sanitizeUrlForAnalysis(value));
        const hadQuery = Boolean(url.search);
        url.search = "";
        url.hash = "";
        return `${url.href}${hadQuery ? " (query parameters hidden)" : ""}`;
    } catch {
        return "Destination unavailable";
    }
}
