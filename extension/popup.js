import { normalizeCheckBeforeTarget } from "./check-before.mjs";

document.addEventListener("DOMContentLoaded", async () => {
    const $ = (id) => document.getElementById(id);
    const safeOrigin = (raw) => { try { const u = new URL(raw); return ["http:", "https:"].includes(u.protocol) ? u.origin : "Browser internal page"; } catch { return "Website unavailable"; } };
    async function backendStatus() {
        try {
            const stored = await chrome.storage.sync.get("spotFakeApiUrl");
            const base = stored.spotFakeApiUrl || "http://127.0.0.1:8000";
            const u = new URL(base);
            if (!["https:"].includes(u.protocol) && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return false;
            const response = await fetch(`${u.origin}/health`, { signal: AbortSignal.timeout(3000) });
            const body = await response.json();
            return response.ok && body?.status === "healthy";
        } catch { return false; }
    }
    async function accountFeatureStatus(backendOnline) {
        const element = $("accountFeatureStatus");
        try {
            const result = await chrome.runtime.sendMessage({ type: "AUTH_STATUS" });
            element.textContent = result?.success && result.connected && backendOnline
                ? `Account connected as ${result.user.email}; cloud features are available.`
                : result?.success && result.connected
                    ? "Account connected; cloud features need the backend. Local protection remains active."
                    : "Account activity and cloud cache sync require sign-in; sign-in is temporarily unavailable.";
        } catch {
            element.textContent = "Account activity and cloud cache sync require sign-in.";
        }
    }
    const checkForm = $("checkBeforeForm");
    checkForm.addEventListener("submit", async event => {
        event.preventDefault();
        const input = $("checkBeforeUrl");
        const status = $("checkBeforeStatus");
        const button = $("checkBeforeButton");
        const target = normalizeCheckBeforeTarget(input.value);
        if (!target) {
            status.textContent = "Enter a valid HTTP or HTTPS URL without embedded credentials.";
            input.setAttribute("aria-invalid", "true");
            input.focus();
            return;
        }
        input.removeAttribute("aria-invalid");
        button.disabled = true;
        status.textContent = "Opening a protected check page…";
        try {
            const response = await chrome.runtime.sendMessage({ type: "CREATE_CHECK_BEFORE", targetUrl: target });
            if (!response?.success) throw new Error(response?.error || "Could not start the destination check.");
            window.close();
        } catch (error) {
            status.textContent = error.message || "Could not start the destination check.";
            button.disabled = false;
        }
    });
    try {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs[0];
        $("currentUrl").textContent = tab?.url ? safeOrigin(tab.url) : "Unable to detect current tab";
        const state = await chrome.storage.local.get("spotFakeResults");
        const item = tab?.id === undefined ? null : state.spotFakeResults?.[String(tab.id)];
        if (item) {
            const level = String(item.risk_level || "UNKNOWN").toUpperCase();
            $("riskLevel").textContent = item.risk_points == null ? level : `${level} · ${item.risk_points} risk points`;
            $("riskLevel").className = `popup-risk risk-${level.toLowerCase()}`;
            $("riskMessage").textContent = Array.isArray(item.reasons) && item.reasons.length ? item.reasons.join(" ") : level === "LOW" ? "No high-risk signals were detected." : "No explanation is available for this result.";
        }
        const online = await backendStatus();
        $("protectionStatus").textContent = "Extension is running";
        $("backendStatus").textContent = online ? "Analysis backend is reachable" : "Analysis backend is unavailable";
        $("backendStatus").className = online ? "online" : "offline";
        await accountFeatureStatus(online);
        const rules = await chrome.declarativeNetRequest.getDynamicRules();
        $("ruleStatus").textContent = `${rules.length} active local block rule${rules.length === 1 ? "" : "s"}`;
    } catch {
        $("protectionStatus").textContent = "Extension status unavailable";
        $("backendStatus").textContent = "Could not read extension state";
        $("riskLevel").textContent = "Unavailable";
        $("riskMessage").textContent = "Try reloading the extension from chrome://extensions.";
    }
});
