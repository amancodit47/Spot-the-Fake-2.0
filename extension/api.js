const API_URL = "http://127.0.0.1:8000";

async function checkURL(url) {
    try {
        const response = await fetch(
            `${API_URL}/api/v1/precheck`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ url })
            }
        );

        if (!response.ok) {
            throw new Error(`API error: ${response.status}`);
        }

        return await response.json();

    } catch (error) {
        console.error("[Spot the Fake] URL precheck error:", error);

        return {
            allowed: true,
            risk_score: 0,
            risk_level: "UNKNOWN",
            error: true
        };
    }
}


async function analyzePageSignals(url, signals) {
    try {
        const response = await fetch(
            `${API_URL}/api/v1/analyze-page`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    url: url,
                    signals: signals
                })
            }
        );

        if (!response.ok) {
            const errorText = await response.text();
            throw new Error(
                `Page analysis API error: ${response.status} ${errorText}`
            );
        }

        return await response.json();

    } catch (error) {
        console.error("[Spot the Fake] Page analysis API error:", error);

        return {
            allowed: true,
            risk_level: "UNKNOWN",
            risk_points: 0,
            reasons: [],
            error: true
        };
    }
}