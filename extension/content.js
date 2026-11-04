(() => {
    "use strict";

    // Do not inspect browser-internal or non-HTTP pages.
    if (!["http:", "https:"].includes(window.location.protocol)) {
        return;
    }

    const MAX_FORMS = 100;
    const MAX_IFRAMES = 100;

    function getHostname(value) {
        try {
            return new URL(value, window.location.href).hostname
                .toLowerCase()
                .replace(/\.$/, "");
        } catch {
            return "";
        }
    }

    // Treat subdomains of the same hostname as same-site.
    // This is a lightweight heuristic, not a full public-suffix check.
    function isSameSite(hostA, hostB) {
        if (!hostA || !hostB) {
            return false;
        }

        return (
            hostA === hostB ||
            hostA.endsWith("." + hostB) ||
            hostB.endsWith("." + hostA)
        );
    }

    function getPageSignals() {
        const pageHost = window.location.hostname
            .toLowerCase()
            .replace(/\.$/, "");

        const forms = Array.from(document.forms).slice(0, MAX_FORMS);

        let passwordFieldCount = 0;
        let loginFormCount = 0;
        let externalFormCount = 0;

        for (const form of forms) {
            // Inspect only the type/name/placeholder attributes.
            // Never read input values.
            const passwordFields = Array.from(
                form.querySelectorAll('input[type="password"]')
            );

            passwordFieldCount += passwordFields.length;

            const formText = [
                form.getAttribute("id") || "",
                form.getAttribute("name") || "",
                form.getAttribute("action") || "",
                form.innerText || ""
            ].join(" ").toLowerCase();

            const looksLikeLogin =
                passwordFields.length > 0 ||
                /\b(log[\s-]?in|sign[\s-]?in|password|username)\b/i.test(formText);

            if (looksLikeLogin) {
                loginFormCount += 1;
            }

            const action = form.getAttribute("action");

            // An empty action submits to the current page.
            if (action) {
                const actionHost = getHostname(action);

                if (actionHost && !isSameSite(actionHost, pageHost)) {
                    externalFormCount += 1;
                }
            }
        }

        // Count distinct categories of suspicious wording.
        // Do not transmit page text or matched words.
        const visibleText = document.body
            ? (document.body.innerText || "").toLowerCase()
            : "";

        const suspiciousCategories = [
            /\b(verify|confirm|validate)\b.{0,50}\b(account|identity|details)\b/i,
            /\b(account|profile|access)\b.{0,50}\b(suspended|locked|disabled)\b/i,
            /\b(password|credentials|login details)\b/i,
            /\b(security alert|unusual activity|unauthorized access)\b/i
        ];

        const suspiciousTextCount = suspiciousCategories.filter(
            pattern => pattern.test(visibleText)
        ).length;

        const urgencySignal =
            /\b(immediately|urgent|act now|within 24 hours|expires today|final warning)\b/i
                .test(visibleText);

        const paymentSignal =
            /\b(payment failed|billing problem|update payment|payment required|card declined)\b/i
                .test(visibleText);

        const iframeCount = Math.min(
            document.querySelectorAll("iframe").length,
            MAX_IFRAMES
        );

        return {
            password_field_count: Math.min(passwordFieldCount, 100),
            login_form_count: Math.min(loginFormCount, 100),
            external_form_count: Math.min(externalFormCount, 100),
            suspicious_text_count: suspiciousTextCount,
            urgency_signal: urgencySignal,
            payment_signal: paymentSignal,
            iframe_count: iframeCount
        };
    }

    try {
        const signals = getPageSignals();

        chrome.runtime.sendMessage({
    type: "PAGE_ANALYSIS",
    url: window.location.href,
    signals
});
    } catch (error) {
        console.error(
            "[Spot the Fake] Could not collect page signals:",
            error
        );
    }
})();