import math
import re
from urllib.parse import urlparse

import tldextract


# Use the bundled Public Suffix List snapshot and disable filesystem caching.
# Inference must not need a live network fetch or a shared cache lock.
_TLD_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)


FEATURE_COLUMNS = [
    # Existing URL features
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",

    # New structural features
    "PathLength",
    "QueryLength",
    "QueryParameterCount",

    # New semantic features
    "HasLoginKeyword",
    "HasVerifyKeyword",
    "HasPaymentKeyword",
    "HasBankKeyword",
    "HasAccountKeyword",
    "HasSecurityKeyword",
    "HasRewardKeyword",
    "SuspiciousKeywordCount",

    # New entropy features
    "HostnameEntropy",
    "PathEntropy",
]


SUSPICIOUS_KEYWORDS = [
    "login",
    "log-in",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "password",
    "passwd",
    "account",
    "secure",
    "security",
    "update",
    "confirm",
    "confirmation",
    "payment",
    "pay",
    "bank",
    "banking",
    "wallet",
    "crypto",
    "credential",
    "credentials",
    "recover",
    "recovery",
    "unlock",
    "suspend",
    "suspended",
    "reward",
    "prize",
    "bonus",
    "urgent",
]


def is_ip_address(hostname: str) -> int:

    if not hostname:
        return 0

    pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    return int(
        bool(re.match(pattern, hostname))
    )


def calculate_entropy(value: str) -> float:

    if not value:
        return 0.0

    frequencies = {}

    for char in value:
        frequencies[char] = (
            frequencies.get(char, 0) + 1
        )

    length = len(value)

    entropy = 0.0

    for count in frequencies.values():

        probability = count / length

        entropy -= (
            probability
            * math.log2(probability)
        )

    return entropy


def contains_keyword(
    text: str,
    keyword: str,
) -> int:

    return int(
        keyword in text
    )


def extract_url_features(url: str) -> dict:
    """
    Extract URL-only features used by the
    phishing detection model.

    IMPORTANT:
    Training and inference must use this
    exact same function.
    """

    if not url.startswith(
        ("http://", "https://")
    ):
        url = "https://" + url

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    extracted = _TLD_EXTRACTOR(url)

    domain = extracted.domain
    suffix = extracted.suffix
    subdomain = extracted.subdomain

    path = parsed.path or ""
    query = parsed.query or ""

    url_lower = url.lower()

    url_length = len(url)

    # --------------------------------------------------
    # Basic character statistics
    # --------------------------------------------------

    letters = sum(
        char.isalpha()
        for char in url
    )

    digits = sum(
        char.isdigit()
        for char in url
    )

    equals_count = url.count("=")

    qmark_count = url.count("?")

    ampersand_count = url.count("&")

    other_special_chars = sum(
        1
        for char in url
        if char in "@#$%&*+,:;<>[\\]^`{|}~"
    )

    special_chars = sum(
        1
        for char in url
        if not char.isalnum()
        and char not in "/."
    )

    # --------------------------------------------------
    # Obfuscation
    # --------------------------------------------------

    encoded_chars = len(
        re.findall(
            r"%[0-9a-fA-F]{2}",
            url,
        )
    )

    hex_patterns = len(
        re.findall(
            r"0x[0-9a-fA-F]+",
            url,
        )
    )

    obfuscated_chars = (
        encoded_chars
        + hex_patterns
    )

    # --------------------------------------------------
    # Suspicious semantic keywords
    # --------------------------------------------------

    keyword_matches = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]

    suspicious_keyword_count = len(
        keyword_matches
    )

    # --------------------------------------------------
    # Return features
    # --------------------------------------------------

    return {

        # Existing features
        "URLLength": url_length,

        "DomainLength": len(domain),

        "IsDomainIP": is_ip_address(
            hostname
        ),

        "TLDLength": len(suffix),

        "NoOfSubDomain": (
            len(subdomain.split("."))
            if subdomain
            else 0
        ),

        "HasObfuscation": int(
            obfuscated_chars > 0
        ),

        "NoOfObfuscatedChar":
            obfuscated_chars,

        "ObfuscationRatio": (
            obfuscated_chars / url_length
            if url_length > 0
            else 0
        ),

        "NoOfLettersInURL": letters,

        "LetterRatioInURL": (
            letters / url_length
            if url_length > 0
            else 0
        ),

        "NoOfDegitsInURL": digits,

        "DegitRatioInURL": (
            digits / url_length
            if url_length > 0
            else 0
        ),

        "NoOfEqualsInURL":
            equals_count,

        "NoOfQMarkInURL":
            qmark_count,

        "NoOfAmpersandInURL":
            ampersand_count,

        "NoOfOtherSpecialCharsInURL":
            other_special_chars,

        "SpacialCharRatioInURL": (
            special_chars / url_length
            if url_length > 0
            else 0
        ),

        "IsHTTPS": int(
            parsed.scheme.lower()
            == "https"
        ),

        # --------------------------------------------------
        # New structural features
        # --------------------------------------------------

        "PathLength": len(path),

        "QueryLength": len(query),

        "QueryParameterCount": (
            len(
                [
                    parameter
                    for parameter in query.split("&")
                    if parameter
                ]
            )
            if query
            else 0
        ),

        # --------------------------------------------------
        # New semantic features
        # --------------------------------------------------

        "HasLoginKeyword": contains_keyword(
            url_lower,
            "login",
        ),

        "HasVerifyKeyword": contains_keyword(
            url_lower,
            "verify",
        ),

        "HasPaymentKeyword": contains_keyword(
            url_lower,
            "payment",
        ),

        "HasBankKeyword": contains_keyword(
            url_lower,
            "bank",
        ),

        "HasAccountKeyword": contains_keyword(
            url_lower,
            "account",
        ),

        "HasSecurityKeyword": contains_keyword(
            url_lower,
            "secure",
        ),

        "HasRewardKeyword": contains_keyword(
            url_lower,
            "reward",
        ),

        "SuspiciousKeywordCount":
            suspicious_keyword_count,

        # --------------------------------------------------
        # Entropy
        # --------------------------------------------------

        "HostnameEntropy":
            calculate_entropy(hostname),

        "PathEntropy":
            calculate_entropy(path),
    }
