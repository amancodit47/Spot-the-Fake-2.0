import test from "node:test";
import assert from "node:assert/strict";
import { hasSensitiveUrlData, sanitizeUrlForAnalysis, sanitizeUrlForDisplay } from "../url-privacy.mjs";
import { createThreatRecord, pruneThreats } from "../threat-intel.mjs";

const confirmed = { allowed: false, risk_level: "HIGH", risk_points: 8, phishing_probability: 0.99, reasons: ["Synthetic fixture"] };

test("analysis URL redaction removes credentials, secret values, opaque path identifiers, and fragments", () => {
    const input = "https://alice:pw@example.net/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig?access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig&email=person%40example.com#fragment-secret";
    const sanitized = sanitizeUrlForAnalysis(input);
    for (const secret of ["alice", "pw@", "eyJhbGciOiJIUzI1NiJ9", "person%40example.com", "fragment-secret"]) {
        assert.equal(sanitized.includes(secret), false, secret);
    }
    assert.equal(new URL(sanitized).username, "");
    assert.equal(new URL(sanitized).password, "");
    assert.equal(new URL(sanitized).hash, "");
    assert.equal(new URL(sanitized).searchParams.get("access_token").includes("eyJ"), false);
});

test("ordinary URL signals remain intact and warning display hides every query value", () => {
    const original = "https://secure-login.example/verify/account?next=login&token=phase4a#private";
    const sanitized = sanitizeUrlForAnalysis(original);
    assert.equal(new URL(sanitized).searchParams.get("next"), "login");
    assert.equal(new URL(sanitized).searchParams.get("token"), "xxxxx0x");
    assert.match(sanitizeUrlForDisplay(original), /^https:\/\/secure-login\.example\/verify\/account \(query parameters hidden\)$/);
    assert.equal(sanitizeUrlForAnalysis("https://example.com/path?next=login"), "https://example.com/path?next=login");
});

test("supported search-result URLs omit query text before analysis transmission", () => {
    const cases = [
        ["https://www.google.com/search?q=private+search+terms", "https://www.google.com/search"],
        ["https://www.google.com/search?client=browser&q=private", "https://www.google.com/search"],
        ["https://www.bing.com/search?q=private", "https://www.bing.com/search"],
        ["https://search.yahoo.com/search?p=private", "https://search.yahoo.com/search"],
        ["https://duckduckgo.com/?q=private", "https://duckduckgo.com/"]
    ];
    for (const [input, expected] of cases) {
        const sanitized = sanitizeUrlForAnalysis(input);
        assert.equal(sanitized, expected);
        assert.equal(sanitized.includes("private"), false);
    }
    // Exact host/path matching: lookalikes and non-result routes retain the
    // existing general query-redaction behavior.
    assert.equal(
        sanitizeUrlForAnalysis("https://google.com.attacker.example/search?q=private"),
        "https://google.com.attacker.example/search?q=private"
    );
    assert.equal(
        sanitizeUrlForAnalysis("https://www.google.com/account?q=private"),
        "https://www.google.com/account?q=private"
    );
});

test("sensitive-query URLs are never persisted as threat entries; unrelated safe entries remain", () => {
    assert.equal(hasSensitiveUrlData("https://bad.example/login?token=secret"), true);
    assert.equal(hasSensitiveUrlData("https://bad.example/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig"), true);
    assert.equal(hasSensitiveUrlData("https://bad.example/login"), false);
    assert.equal(createThreatRecord("https://bad.example/login?token=secret", confirmed), null);
    const safe = createThreatRecord("https://other.example/login", confirmed);
    const old = { url: "https://bad.example/login?token=secret", kind: "url", expires_at: Date.now() + 10000, added_at: Date.now() };
    assert.deepEqual(Object.keys(pruneThreats({ [safe.url]: safe, [old.url]: old })), [safe.url]);
});
