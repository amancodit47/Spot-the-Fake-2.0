const params = new URLSearchParams(window.location.search);

const domain = params.get("domain") || "Unknown";
const domainAge = params.get("domainAge") || "Unknown";
const domainRisk = params.get("domainRisk") || "UNKNOWN";
const url = params.get("url") || "";
const score = params.get("score");
const level = params.get("level");
const reasonsParam = params.get("reasons");

const domainElement = document.getElementById("domain");
const domainAgeElement = document.getElementById("domainAge");
const domainRiskElement = document.getElementById("domainRisk");
const urlElement = document.getElementById("url");
const scoreElement = document.getElementById("score");
const reasonsContainer = document.getElementById("reasons");
const paramsRuleId = params.get("ruleId");

const newTabButton = document.getElementById("newTabButton");
const continueButton = document.getElementById("continueButton");
const continueWarning = document.getElementById("continueWarning");
const developerTestToken = params.get("diagnosticTest");
const checkBeforeToken = params.get("checkBefore");

if (developerTestToken) {
    document.querySelectorAll(".container > :not(#developerTestPanel)").forEach(element => { element.hidden = true; });
    const panel = document.getElementById("developerTestPanel");
    const status = document.getElementById("developerTestStatus");
    const close = document.getElementById("developerTestClose");
    panel.hidden = false;
    async function waitForTestStatus() {
        for (let attempt = 0; attempt < 20; attempt += 1) {
            const result = await chrome.runtime.sendMessage({ type: "GET_DNR_TEST_STATUS", token: developerTestToken });
            if (!result?.success || result.status !== "running") return result;
            await new Promise(resolve => setTimeout(resolve, 100));
        }
        return { success: false };
    }
    waitForTestStatus().then(result => {
        status.textContent = result?.success && result.status === "passed" && result.ruleRemoved
            ? "PASS: Chrome redirected the .invalid main-frame request and the session DNR rule was removed and verified."
            : "The test redirect arrived, but rule removal could not be verified. Inspect the extension service worker logs.";
        document.getElementById("developerTestTitle").textContent = result?.success && result.status === "passed" && result.ruleRemoved
            ? "Chrome runtime test passed"
            : "Chrome runtime test needs inspection";
    }).catch(() => { status.textContent = "Could not read the test result from the service worker."; });
    close.addEventListener("click", () => chrome.runtime.sendMessage({ type: "CLEANUP_DNR_TEST", token: developerTestToken }));
} else {

let threatRuleId = paramsRuleId;
let checkBeforeTarget = "";
if (!threatRuleId && !checkBeforeToken) continueButton.hidden = true;

if (checkBeforeToken) {
    continueButton.disabled = true;
    document.querySelector(".blocked-container > .message").textContent = "Spot the Fake confirmed this destination as a high-confidence threat before opening it.";
    document.querySelector(".blocked-container > .reason").textContent = "Review the evidence below. Continuing uses the same two-step, exact-URL, tab-scoped one-time bypass.";
    chrome.runtime.sendMessage({ type: "GET_CHECK_BEFORE_WARNING", reference: checkBeforeToken }).then(response => {
        if (!response?.success) {
            urlElement.textContent = "Destination details are unavailable.";
            scoreElement.textContent = "Risk Level: UNKNOWN";
            continueButton.hidden = true;
            return;
        }
        checkBeforeTarget = response.targetAvailable ? "session-bound" : "";
        continueButton.disabled = false;
        urlElement.textContent = response.displayUrl;
        domainElement.textContent = response.hostname;
        scoreElement.textContent = `Risk Level: HIGH | Risk Points: ${response.risk_points}`;
        reasonsContainer.replaceChildren();
        for (const reason of response.reasons) {
            const item = document.createElement("li");
            item.textContent = reason;
            reasonsContainer.appendChild(item);
        }
    }).catch(() => {
        urlElement.textContent = "Destination details are unavailable.";
        scoreElement.textContent = "Risk Level: UNKNOWN";
        continueButton.hidden = true;
    });
}

async function loadCachedThreat() {
    if (!threatRuleId) return;
    try {
        const response = await chrome.runtime.sendMessage({
            type: "GET_BLOCKED_THREAT",
            ruleId: threatRuleId
        });
        const threat = response?.threat;
        if (!response?.success || !threat) return;
        const displayUrl = threat.kind === "url" ? threat.url : `${threat.url} (domain-wide protection)`;
        urlElement.textContent = displayUrl;
        domainElement.textContent = threat.kind === "domain" ? threat.url : new URL(threat.url).hostname;
        scoreElement.textContent = `Risk Level: ${threat.risk_level} | Risk Points: ${threat.risk_points}`;
        reasonsContainer.replaceChildren();
        for (const reason of threat.reasons || []) {
            const item = document.createElement("li");
            item.textContent = reason;
            reasonsContainer.appendChild(item);
        }
        if (!threat.reasons?.length) {
            const item = document.createElement("li");
            item.textContent = "The detection service confirmed this threat with high confidence.";
            reasonsContainer.appendChild(item);
        }
        if (threat.kind !== "url") continueButton.hidden = true;
        return threat;
    } catch (error) {
        console.warn("[Spot the Fake] Could not load threat details:", error);
    }
}

// Display domain intelligence.
domainElement.textContent = domain;

domainAgeElement.textContent =
    domainAge === "Unknown" ? "Unknown" : `${domainAge} days`;

domainRiskElement.textContent = domainRisk;

// Display the blocked URL and risk details.
urlElement.textContent = url || "Unknown URL";

scoreElement.textContent =
    `Risk Level: ${level || "UNKNOWN"} | Risk Score: ${score || "N/A"}`;

// Display reasons safely using textContent.
let reasons = [];

try {
    reasons = reasonsParam ? JSON.parse(reasonsParam) : [];
} catch (error) {
    console.error(
        "[Spot the Fake] Could not parse reasons:",
        error
    );
}

reasonsContainer.replaceChildren();

if (!Array.isArray(reasons) || reasons.length === 0) {
    const item = document.createElement("li");
    item.textContent =
        "The website exceeded the configured security threshold.";
    reasonsContainer.appendChild(item);
} else {
    reasons.forEach((reason) => {
        const item = document.createElement("li");
        item.textContent = String(reason);
        reasonsContainer.appendChild(item);
    });
}

// Open a new tab.
newTabButton.addEventListener("click", () => {
    if (checkBeforeToken) {
        void chrome.runtime.sendMessage({ type: "LEAVE_CHECK_BEFORE", reference: checkBeforeToken });
        return;
    }
    chrome.tabs.create({
        url: "chrome://newtab/"
    });
});

loadCachedThreat().then(threat => {
    if (threat?.kind === "url") {
        // Bypass always uses the canonical URL held in the threat cache.
        continueButton.dataset.targetUrl = threat.url;
    }
});

// Show warning first. A second click confirms the user's choice.
continueButton.addEventListener("click", async () => {
    const targetUrl = checkBeforeToken ? checkBeforeTarget : (continueButton.dataset.targetUrl || url);
    if (!targetUrl || (!threatRuleId && !checkBeforeToken)) {
        continueWarning.textContent =
            "The original website URL is unavailable.";
        continueWarning.classList.add("visible");
        return;
    }

    if (!continueButton.dataset.confirmed) {
        continueButton.dataset.confirmed = "true";
        continueButton.textContent = "Confirm Continue";
        continueWarning.textContent =
            "Warning: continuing may expose you to phishing, malware, " +
            "or attempts to steal your information. Click Confirm Continue " +
            "only if you trust this website.";
        continueWarning.classList.add("visible");
        return;
    }

    continueButton.disabled = true;
    continueButton.textContent = "Opening site...";

    try {
        const response = await chrome.runtime.sendMessage({
            type: checkBeforeToken ? "ALLOW_CHECK_BEFORE_ONCE" : "ALLOW_ONCE",
            url: targetUrl,
            ruleId: threatRuleId,
            reference: checkBeforeToken
        });

        if (!response || response.success !== true) {
            throw new Error(
                response?.error || "Could not continue to the website."
            );
        }
    } catch (error) {
        console.error(
            "[Spot the Fake] Continue anyway failed:",
            error
        );

        continueButton.disabled = false;
        continueButton.textContent = "Confirm Continue";
        continueWarning.textContent =
            "Could not open the website. Please try again.";
        continueWarning.classList.add("visible");
    }
});
}
