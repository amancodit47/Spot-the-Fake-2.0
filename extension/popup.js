document.addEventListener("DOMContentLoaded", async () => {
    const currentUrlElement = document.getElementById("currentUrl");
    const riskLevelElement = document.getElementById("riskLevel");
    const riskMessageElement = document.getElementById("riskMessage");

    function isRestrictedPage(url) {
        return (
            url.startsWith("chrome://") ||
            url.startsWith("chrome-extension://") ||
            url.startsWith("about:")
        );
    }

    function isBlockedPage(url) {
        try {
            const parsed = new URL(url);

            return (
                parsed.protocol === "chrome-extension:" &&
                parsed.pathname.endsWith("/blocked/blocked.html")
            );
        } catch {
            return false;
        }
    }

    function getOriginalUrl(url) {
        try {
            const parsed = new URL(url);

            if (isBlockedPage(url)) {
                return parsed.searchParams.get("url") || url;
            }
        } catch (error) {
            console.warn("[Spot the Fake] Could not parse URL:", error);
        }

        return url;
    }

    function displayResult(level, score, reasons = []) {
        const normalizedLevel = String(level || "UNKNOWN").toUpperCase();

        riskLevelElement.className = "risk";

        if (score === undefined || score === null || score === "") {
            riskLevelElement.textContent = normalizedLevel;
        } else {
            riskLevelElement.textContent =
                `${normalizedLevel} · Risk points: ${score}`;
        }

        if (normalizedLevel === "LOW") {
            riskLevelElement.classList.add("risk-low");
            riskMessageElement.textContent =
                "No high-risk signals were detected.";
            return;
        }

        if (normalizedLevel === "MEDIUM") {
            riskLevelElement.classList.add("risk-medium");
            riskMessageElement.textContent =
                "Some suspicious signals were detected. Stay cautious.";
            return;
        }

        if (normalizedLevel === "HIGH") {
            riskLevelElement.classList.add("risk-high");

            const validReasons = Array.isArray(reasons)
                ? reasons.filter(reason => typeof reason === "string")
                : [];

            riskMessageElement.textContent = validReasons.length
                ? `High-risk signals were detected. Reasons: ${validReasons.join(" ")}`
                : "High-risk signals were detected on this page.";

            return;
        }

        riskMessageElement.textContent =
            "The scan result is unavailable.";
    }

    try {
        const tabs = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        const tab = tabs[0];

        if (!tab || !tab.url || tab.id === undefined) {
            currentUrlElement.textContent =
                "Unable to detect current tab.";
            displayResult("UNKNOWN", null);
            return;
        }

        currentUrlElement.textContent = getOriginalUrl(tab.url);

        /*
         * On the extension's blocked page, read the authoritative
         * result from the blocked-page URL parameters.
         */
        if (isBlockedPage(tab.url)) {
            const blockedUrl = new URL(tab.url);
            const level = blockedUrl.searchParams.get("level") || "UNKNOWN";
            const score = blockedUrl.searchParams.get("score");
            let reasons = [];

            try {
                const reasonsParam =
                    blockedUrl.searchParams.get("reasons");

                reasons = reasonsParam
                    ? JSON.parse(reasonsParam)
                    : [];
            } catch (error) {
                console.warn(
                    "[Spot the Fake] Could not parse blocked reasons:",
                    error
                );
            }

            displayResult(level, score, reasons);
            return;
        }

        if (isRestrictedPage(tab.url)) {
            riskLevelElement.textContent = "Not scanned";
            riskMessageElement.textContent =
                "Browser internal pages are not analyzed.";
            return;
        }

        const stored = await chrome.storage.local.get("spotFakeResults");
        const results = stored.spotFakeResults || {};
        const result = results[String(tab.id)];

        if (!result) {
            riskLevelElement.textContent = "Not scanned yet";
            riskMessageElement.textContent =
                "Waiting for the extension's detection result.";
            return;
        }

        // Prefer the integer risk-points field.
        // Do not display phishing_probability or risk_score as points.
        const score =
            result.risk_points !== undefined &&
            result.risk_points !== null
                ? result.risk_points
                : null;

        displayResult(
            result.risk_level,
            score,
            result.reasons || []
        );
    } catch (error) {
        console.error("[Spot the Fake] Popup error:", error);

        currentUrlElement.textContent =
            "Could not load current tab.";
        riskLevelElement.textContent = "Unavailable";
        riskMessageElement.textContent =
            "Check that the extension is enabled.";
    }
});