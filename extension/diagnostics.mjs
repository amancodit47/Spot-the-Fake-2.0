const sensitiveUrl = value => {
    try {
        const parsed = new URL(value);
        return { origin: parsed.origin, hostname: parsed.hostname };
    } catch {
        return {};
    }
};

export function createDiagnosticLogger({ getInstallType, write = (...args) => console.info(...args) }) {
    let enabled;
    return async (event, fields = {}) => {
        if (enabled === undefined) {
            try { enabled = await getInstallType() === "development"; }
            catch { enabled = false; }
        }
        if (!enabled) return;
        const safe = { event };
        for (const [key, value] of Object.entries(fields)) {
            if (key === "url") Object.assign(safe, sensitiveUrl(value));
            else if (["endpoint", "risk_level", "risk_points", "phishing_probability", "decision", "rule_id", "cached_rule_id", "allow_rule_id", "result", "source", "status", "reason", "priority", "action_type", "resource_types", "tab_ids", "tab_id", "expires_at", "navigation_generation", "event_stage"].includes(key)) {
                if (typeof value === "string" || (typeof value === "number" && Number.isFinite(value))) safe[key] = value;
                else if (key === "navigation_generation" && value === null) safe[key] = null;
            } else if (key === "correlation_id" && typeof value === "string" && /^[a-f0-9-]{36}$/i.test(value)) {
                safe[key] = value;
            } else if (key === "url_fingerprint" && typeof value === "string" && /^[a-f0-9]{64}$/.test(value)) {
                safe[key] = value;
            }
        }
        write("[Spot the Fake diagnostic]", safe);
    };
}

const diagnostic = createDiagnosticLogger({
    getInstallType: async () => {
        if (!globalThis.chrome?.management?.getSelf) return "production";
        const self = await chrome.management.getSelf();
        return self.installType;
    }
});

export default diagnostic;
