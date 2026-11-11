import { getCheckBeforeDisplayUrl } from "./check-before.mjs";

const params = new URLSearchParams(location.search);
const reference = params.get("ref") || "";
const statusElement = document.getElementById("gateStatus");
const destinationElement = document.getElementById("gateDestination");
const actions = document.getElementById("gateActions");
const retryButton = document.getElementById("retryButton");
const leaveButton = document.getElementById("leaveButton");
let busy = false;

function setUnknown(message, retryable = true) {
    document.getElementById("gateTitle").textContent = "Destination not verified";
    statusElement.textContent = message || "The analysis service could not verify this destination. It has not been opened.";
    actions.hidden = false;
    retryButton.disabled = false;
    retryButton.hidden = !retryable;
}

async function startCheck() {
    if (busy || !reference) return;
    busy = true;
    actions.hidden = true;
    retryButton.disabled = true;
    document.getElementById("gateTitle").textContent = "Checking destination";
    statusElement.textContent = "The website will remain unopened while its URL is checked.";
    try {
        const response = await chrome.runtime.sendMessage({ type: "START_CHECK_BEFORE", reference });
        if (!response?.success) setUnknown(response?.error || "The check could not be completed. The destination has not been opened.", response?.retryable !== false);
        else if (["unknown", "interrupted"].includes(response.status)) setUnknown(response.message);
        else if (response.status === "checking") statusElement.textContent = "The destination is being checked…";
    } catch {
        setUnknown("The extension could not complete the check. The destination has not been opened.");
    } finally {
        busy = false;
    }
}

retryButton.addEventListener("click", () => startCheck());
leaveButton.addEventListener("click", async () => {
    leaveButton.disabled = true;
    await chrome.runtime.sendMessage({ type: "LEAVE_CHECK_BEFORE", reference }).catch(() => {});
});

if (!reference || !/^[0-9a-f-]{36}$/i.test(reference)) {
    setUnknown("This check session is invalid or expired. The destination has not been opened.", false);
} else {
    chrome.runtime.sendMessage({ type: "GET_CHECK_BEFORE", reference }).then(response => {
        if (!response?.success) return setUnknown(response?.error, response?.retryable !== false);
        destinationElement.textContent = getCheckBeforeDisplayUrl(response);
        if (response.status === "unknown") setUnknown(response.message);
        else if (response.status === "checking") {
            statusElement.textContent = "The destination is being checked…";
        } else if (response.status === "pending") startCheck();
        else if (response.status === "threat") setUnknown("A confirmed threat requires the warning page. Opening the warning…", false);
        else if (response.status !== "allowed") setUnknown("This check session is no longer active. The destination has not been opened.", false);
    }).catch(() => setUnknown("The check session could not be recovered. The destination has not been opened."));
}
