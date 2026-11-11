from app.services.domain_intelligence import get_registered_domain


# Keep this mapping deliberately small and auditable. It is corroborating
# evidence only; a mismatch is never sufficient to block a destination.
BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.in", "amazon.co.jp"),
    "microsoft": ("microsoft.com", "live.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "linkedin": ("linkedin.com",),
    "netflix": ("netflix.com",),
}
BRAND_LABELS = {"paypal": "PayPal", "amazon": "Amazon", "microsoft": "Microsoft", "apple": "Apple", "google": "Google", "facebook": "Facebook", "instagram": "Instagram", "linkedin": "LinkedIn", "netflix": "Netflix"}


def detect_brand_mismatches(claimed_brands: list[str], url: str) -> list[dict[str, str]]:
    actual_domain = get_registered_domain(url)
    if not actual_domain:
        return []

    evidence = []
    for brand in dict.fromkeys(claimed_brands):
        expected_domains = BRAND_DOMAINS.get(brand)
        if not expected_domains or actual_domain in expected_domains:
            continue
        evidence.append({
            "brand": brand,
            "claimed_domain": actual_domain,
            "expected_domains": list(expected_domains),
            "reason": f"Page claims to represent {BRAND_LABELS[brand]} but is hosted on {actual_domain}.",
        })
        if len(evidence) >= 3:
            break
    return evidence
