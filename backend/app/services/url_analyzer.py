import math
import re
from urllib.parse import urlparse

import tldextract

_TLD_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)


SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "update",
    "password",
    "wallet",
    "payment",
    "bank",
    "signin",
    "confirm",
    "claim",
    "reward",
    "free",
    "urgent",
}


def calculate_entropy(value: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not value:
        return 0.0

    frequencies = {}

    for char in value:
        frequencies[char] = frequencies.get(char, 0) + 1

    length = len(value)

    entropy = 0.0

    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def is_ip_address(hostname: str) -> bool:
    """Check whether hostname is an IPv4 address."""
    if not hostname:
        return False

    pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    return bool(re.match(pattern, hostname))


def analyze_url(url: str) -> dict:
    """Extract fraud-related features from a URL."""

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    extracted = _TLD_EXTRACTOR(url)

    domain = extracted.domain
    suffix = extracted.suffix
    subdomain = extracted.subdomain

    url_lower = url.lower()

    suspicious_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]

    special_characters = sum(
        1
        for char in url
        if char in "@-_=%?&"
    )

    digit_count = sum(
        1
        for char in url
        if char.isdigit()
    )

    hyphen_count = url.count("-")

    subdomain_count = (
        len(subdomain.split("."))
        if subdomain
        else 0
    )

    ip_address = is_ip_address(hostname)

    https_enabled = parsed.scheme.lower() == "https"

    entropy = calculate_entropy(url)

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "https": https_enabled,
        "uses_ip_address": ip_address,
        "subdomain_count": subdomain_count,
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "special_character_count": special_characters,
        "entropy": entropy,
        "suspicious_keyword_count": len(suspicious_keywords),
        "suspicious_keywords": suspicious_keywords,
        "domain": domain,
        "tld": suffix,
    }

    risk_score = calculate_risk_score(features)

    if risk_score >= 0.70:
        risk_level = "HIGH"
    elif risk_score >= 0.40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "url": url,
        "risk_score": round(risk_score, 4),
        "risk_level": risk_level,
        "features": features,
    }


def calculate_risk_score(features: dict) -> float:
    """Calculate an initial heuristic risk score."""

    score = 0.0

    if features["uses_ip_address"]:
        score += 0.25

    if not features["https"]:
        score += 0.10

    if features["url_length"] > 100:
        score += 0.10

    if features["url_length"] > 150:
        score += 0.05

    if features["subdomain_count"] >= 3:
        score += 0.10

    if features["hyphen_count"] >= 3:
        score += 0.05

    if features["special_character_count"] >= 5:
        score += 0.05

    if features["suspicious_keyword_count"] >= 1:
        score += 0.10

    if features["suspicious_keyword_count"] >= 3:
        score += 0.10

    if features["entropy"] > 4.0:
        score += 0.10

    return min(score, 1.0)
