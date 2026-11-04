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

const newTabButton = document.getElementById("newTabButton");
const continueButton = document.getElementById("continueButton");
const continueWarning = document.getElementById("continueWarning");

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
    chrome.tabs.create({
        url: "chrome://newtab/"
    });
});

// Show warning first. A second click confirms the user's choice.
continueButton.addEventListener("click", async () => {
    if (!url) {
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
            type: "ALLOW_ONCE",
            url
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