importScripts("api.js");

"use strict";

const BLOCK_THRESHOLD = 0.70;

const BYPASS_STORAGE_KEY = "spotFakeOneTimeBypass";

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

// Save the URL the user explicitly chose to continue to.
async function setOneTimeBypass(tabId, url) {
    const bypasses = await getOneTimeBypass();

    bypasses[String(tabId)] = url;

    await chrome.storage.session.set({
        [BYPASS_STORAGE_KEY]: bypasses
    });
}

// Check whether the current URL has an active user override.
async function isUserAllowedUrl(tabId, url) {
    const bypasses = await getOneTimeBypass();
    const key = String(tabId);
    const allowedUrl = bypasses[key];

    if (!allowedUrl) {
        return false;
    }

    // Keep the override only for the exact URL.
    if (allowedUrl === url) {
        return true;
    }

    // The tab navigated elsewhere, so remove the old override.
    delete bypasses[key];

    await chrome.storage.session.set({
        [BYPASS_STORAGE_KEY]: bypasses
    });

    return false;
}

// Handle the Continue Anyway button on the blocked page.
chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {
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

        let parsedUrl;

        try {
            parsedUrl = new URL(targetUrl);
        } catch {
            sendResponse({
                success: false,
                error: "Invalid website URL."
            });

            return;
        }

        // Only allow normal web pages.
        if (!["http:", "https:"].includes(parsedUrl.protocol)) {
            sendResponse({
                success: false,
                error: "Only HTTP and HTTPS websites can be opened."
            });

            return;
        }

        (async () => {
            try {
                // Store the override before navigating.
                await setOneTimeBypass(tabId, targetUrl);

                await chrome.tabs.update(tabId, {
                    url: targetUrl
                });

                sendResponse({
                    success: true
                });
            } catch (error) {
                console.error(
                    "[Spot the Fake] Could not allow URL:",
                    error
                );

                sendResponse({
                    success: false,
                    error: "Could not open the website."
                });
            }
        })();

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
            ...result,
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
    try {
        const parsedURL = new URL(url);

        return (
            parsedURL.hostname === "localhost" ||
            parsedURL.hostname === "127.0.0.1" ||
            parsedURL.hostname === "::1"
        );
    } catch (error) {
        console.error(
            "[Spot the Fake] Invalid URL:",
            url,
            error
        );

        return false;
    }
}

/* --------------------------------
   BLOCKED PAGE HELPER
-------------------------------- */

function redirectToBlockedPage(tabId, url, result) {
    const reasons = Array.isArray(result.reasons)
        ? result.reasons
        : [];

    const domainInfo = result.domain_intelligence || {};

    const blockedURL =
        chrome.runtime.getURL("blocked/blocked.html") +
        "?url=" + encodeURIComponent(url) +
        "&score=" + encodeURIComponent(
            result.risk_points ?? result.risk_score ?? 0
        ) +
        "&riskPoints=" + encodeURIComponent(
            result.risk_points ?? ""
        ) +
        "&phishingProbability=" + encodeURIComponent(
            result.phishing_probability ?? ""
        ) +
        "&level=" + encodeURIComponent(
            result.risk_level || "UNKNOWN"
        ) +
        "&reasons=" + encodeURIComponent(
            JSON.stringify(reasons)
        ) +
        "&domain=" + encodeURIComponent(
            domainInfo.domain || "Unknown"
        ) +
        "&domainAge=" + encodeURIComponent(
            domainInfo.domain_age_days ?? "Unknown"
        ) +
        "&domainRisk=" + encodeURIComponent(
            domainInfo.domain_age_risk || "UNKNOWN"
        );

    chrome.tabs.update(tabId, {
        url: blockedURL
    });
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

        // Ignore browser and extension pages.
        if (isIgnoredBrowserURL(url)) {
            return;
        }

        // If the user confirmed this exact URL, do not block it.
        const userAllowed = await isUserAllowedUrl(tabId, url);

        if (userAllowed) {
            console.log(
                "[Spot the Fake] User override active; skipping URL check:",
                url
            );

            return;
        }

        // Skip localhost URL prechecks, but allow content.js
        // to send page signals for local test pages.
        if (isLocalDevelopmentURL(url)) {
            console.log(
                "[Spot the Fake] Local development URL - skipping URL precheck:",
                url
            );

            return;
        }

        console.log(
            "[Spot the Fake] Checking:",
            url
        );

        try {
            const result = await checkURL(url);

            await saveTabResult(tabId, result);

            console.log(
                "[Spot the Fake] URL precheck result:",
                result
            );

            const riskScore = Number(result.risk_score ?? 0);

            if (
                riskScore >= BLOCK_THRESHOLD &&
                result.allowed === false
            ) {
                console.warn(
                    "[Spot the Fake] URL BLOCKED:",
                    url,
                    "Risk:",
                    riskScore
                );

                redirectToBlockedPage(
                    tabId,
                    url,
                    result
                );

                return;
            }

            console.log(
                "[Spot the Fake] URL ALLOWED:",
                url,
                "Risk:",
                riskScore
            );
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

        const url =
            message.url ||
            sender.tab?.url ||
            "";

        const signals = message.signals;

        if (!url || isIgnoredBrowserURL(url)) {
            sendResponse({
                received: false,
                error: "Ignored URL"
            });

            return;
        }

        console.log(
            "[Spot the Fake] Page analysis:",
            url
        );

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

        // Acknowledge the content script immediately.
        sendResponse({
            received: true
        });

        // Analyze page signals asynchronously.
        analyzePageSignals(url, signals)
            .then(async (result) => {
                console.log(
                    "[Spot the Fake] Page analysis result:",
                    result
                );

                await saveTabResult(tabId, result);

                if (!result || result.error) {
                    console.warn(
                        "[Spot the Fake] Page analysis returned an error."
                    );

                    return;
                }

                // Respect the user's explicit override for this URL.
                const userAllowed = await isUserAllowedUrl(
                    tabId,
                    url
                );

                if (userAllowed) {
                    console.log(
                        "[Spot the Fake] User override active; page-level block skipped:",
                        url
                    );

                    return;
                }

                if (result.allowed === false) {
                    console.warn(
                        "[Spot the Fake] Page-level analysis BLOCKED:",
                        url
                    );

                    redirectToBlockedPage(
                        tabId,
                        url,
                        result
                    );

                    return;
                }

                console.log(
                    "[Spot the Fake] Page-level analysis ALLOWED:",
                    url
                );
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
    try {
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
        const bypasses = await getOneTimeBypass();

        delete bypasses[String(tabId)];

        await chrome.storage.session.set({
            [BYPASS_STORAGE_KEY]: bypasses
        });
    } catch (error) {
        console.error(
            "[Spot the Fake] Could not clean up closed tab data:",
            error
        );
    }
});