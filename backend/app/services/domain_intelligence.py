from datetime import datetime, timezone
from typing import Dict
import httpx
import tldextract


def get_registered_domain(url: str) -> str:
    extracted = tldextract.extract(url)

    if not extracted.domain or not extracted.suffix:
        return ""

    return f"{extracted.domain}.{extracted.suffix}"


def get_domain_intelligence(url: str) -> Dict:
    domain = get_registered_domain(url)

    result = {
        "domain": domain,
        "registration_available": False,
        "registration_date": None,
        "domain_age_days": None,
        "domain_age_risk": "UNKNOWN",
        "lookup_error": None,
    }

    if not domain:
        result["lookup_error"] = "Could not extract registered domain."
        return result

    rdap_url = f"https://rdap.org/domain/{domain}"

    try:
        response = httpx.get(
            rdap_url,
            timeout=5.0,
            follow_redirects=True,
        )

        if response.status_code != 200:
            result["lookup_error"] = (
                f"RDAP lookup returned HTTP {response.status_code}"
            )
            return result

        data = response.json()

        events = data.get("events", [])

        registration_date = None

        for event in events:
            if event.get("eventAction") == "registration":
                registration_date = event.get("eventDate")
                break

        if not registration_date:
            result["lookup_error"] = "Registration date not available."
            return result

        registered_at = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )

        now = datetime.now(timezone.utc)

        age_days = max(
            0,
            (now - registered_at).days
        )

        result["registration_available"] = True
        result["registration_date"] = registration_date
        result["domain_age_days"] = age_days

        if age_days < 30:
            result["domain_age_risk"] = "HIGH"
        elif age_days < 90:
            result["domain_age_risk"] = "MEDIUM"
        else:
            result["domain_age_risk"] = "LOW"

        return result

    except Exception as exc:
        result["lookup_error"] = str(exc)
        return result