from typing import Dict
from urllib.parse import urlparse

from bs4 import BeautifulSoup
import tldextract


SUSPICIOUS_TEXT_KEYWORDS = [
    "verify your account",
    "verify account",
    "verify your identity",
    "confirm your identity",
    "account suspended",
    "account locked",
    "account will be closed",
    "password expired",
    "reset your password",
    "update your password",
    "login immediately",
    "verify immediately",
    "urgent action",
    "action required",
    "security alert",
    "security warning",
    "unusual activity",
    "suspicious activity",
    "payment failed",
    "payment required",
    "confirm payment",
    "update payment",
]


def get_registered_domain(url: str) -> str:
    """
    Extract the registered domain from a URL.

    Example:
        https://login.google.com/page
        -> google.com
    """

    extracted = tldextract.extract(url)

    if not extracted.domain or not extracted.suffix:
        return ""

    return f"{extracted.domain}.{extracted.suffix}".lower()


def is_external_url(target_url: str, page_domain: str) -> bool:
    """
    Determine whether a URL points to a different registered domain.
    """

    if not target_url:
        return False

    target_url = target_url.strip()

    # Relative URLs are not external.
    if target_url.startswith("/"):
        return False

    if target_url.startswith("#"):
        return False

    if target_url.startswith("javascript:"):
        return False

    if target_url.startswith("mailto:"):
        return False

    if target_url.startswith("tel:"):
        return False

    # Protocol-relative URLs
    if target_url.startswith("//"):
        target_url = "https:" + target_url

    parsed = urlparse(target_url)

    if not parsed.netloc:
        return False

    target_domain = get_registered_domain(target_url)

    if not target_domain:
        return False

    return target_domain != page_domain


def analyze_page(html: str, page_url: str) -> Dict:
    """
    Analyze HTML for phishing-related page signals.

    This function does NOT make the final allow/block decision.
    It only extracts security evidence.
    """

    soup = BeautifulSoup(html, "html.parser")

    page_domain = get_registered_domain(page_url)

    # --------------------------------------------------
    # BASIC PAGE INFORMATION
    # --------------------------------------------------

    title = ""

    if soup.title:
        title = soup.title.get_text(
            " ",
            strip=True
        )

    body_text = soup.get_text(
        " ",
        strip=True
    )

    body_text_lower = body_text.lower()

    # --------------------------------------------------
    # PASSWORD FIELDS
    # --------------------------------------------------

    password_fields = soup.find_all(
        "input",
        attrs={"type": "password"}
    )

    password_field_count = len(password_fields)

    # --------------------------------------------------
    # FORMS
    # --------------------------------------------------

    forms = soup.find_all("form")

    login_form_count = 0

    external_form_count = 0

    for form in forms:

        form_text = form.get_text(
            " ",
            strip=True
        ).lower()

        form_action = form.get("action", "")

        input_names = []

        for input_element in form.find_all("input"):

            name = input_element.get("name", "")

            input_type = input_element.get(
                "type",
                ""
            )

            placeholder = input_element.get(
                "placeholder",
                ""
            )

            input_names.append(
                f"{name} {input_type} {placeholder}"
            )

        combined_form_text = (
            form_text
            + " "
            + " ".join(input_names).lower()
        )

        login_indicators = [
            "login",
            "log in",
            "signin",
            "sign in",
            "username",
            "email",
            "password",
        ]

        if (
            any(
                keyword in combined_form_text
                for keyword in login_indicators
            )
            and password_field_count > 0
        ):
            login_form_count += 1

        if is_external_url(
            form_action,
            page_domain
        ):
            external_form_count += 1

    # --------------------------------------------------
    # HIDDEN FIELDS
    # --------------------------------------------------

    hidden_fields = soup.find_all(
        "input",
        attrs={"type": "hidden"}
    )

    hidden_field_count = len(hidden_fields)

    # --------------------------------------------------
    # IFRAMES
    # --------------------------------------------------

    iframe_count = len(
        soup.find_all("iframe")
    )

    # --------------------------------------------------
    # EXTERNAL LINKS
    # --------------------------------------------------

    links = soup.find_all(
        "a",
        href=True
    )

    external_link_count = 0

    for link in links:

        href = link.get("href", "")

        if is_external_url(
            href,
            page_domain
        ):
            external_link_count += 1

    total_link_count = len(links)

    if total_link_count > 0:
        external_link_ratio = (
            external_link_count
            / total_link_count
        )
    else:
        external_link_ratio = 0.0

    # --------------------------------------------------
    # SUSPICIOUS TEXT
    # --------------------------------------------------

    matched_keywords = []

    for keyword in SUSPICIOUS_TEXT_KEYWORDS:

        if keyword in body_text_lower:
            matched_keywords.append(keyword)

    suspicious_text_count = len(
        matched_keywords
    )

    # --------------------------------------------------
    # PAYMENT SIGNALS
    # --------------------------------------------------

    payment_keywords = [
        "credit card",
        "debit card",
        "card number",
        "cvv",
        "cvc",
        "upi",
        "bank account",
        "banking",
        "payment",
        "billing",
    ]

    payment_keyword_matches = [
        keyword
        for keyword in payment_keywords
        if keyword in body_text_lower
    ]

    payment_signal = (
        1
        if payment_keyword_matches
        else 0
    )

    # --------------------------------------------------
    # URGENCY SIGNAL
    # --------------------------------------------------

    urgency_keywords = [
        "urgent",
        "immediately",
        "act now",
        "last warning",
        "final warning",
        "account suspended",
        "account locked",
        "within 24 hours",
        "within 48 hours",
    ]

    urgency_matches = [
        keyword
        for keyword in urgency_keywords
        if keyword in body_text_lower
    ]

    urgency_signal = (
        1
        if urgency_matches
        else 0
    )

    # --------------------------------------------------
    # SECURITY SIGNAL
    # --------------------------------------------------

    security_keywords = [
        "verify",
        "verification",
        "security",
        "password",
        "identity",
        "account",
        "credential",
    ]

    security_matches = [
        keyword
        for keyword in security_keywords
        if keyword in body_text_lower
    ]

    security_signal = (
        1
        if security_matches
        else 0
    )

    # --------------------------------------------------
    # RETURN SECURITY EVIDENCE
    # --------------------------------------------------

    return {
        "page_title": title,

        "page_domain": page_domain,

        "password_field_count": password_field_count,

        "form_count": len(forms),

        "login_form_count": login_form_count,

        "external_form_count": external_form_count,

        "hidden_field_count": hidden_field_count,

        "iframe_count": iframe_count,

        "total_link_count": total_link_count,

        "external_link_count": external_link_count,

        "external_link_ratio": round(
            external_link_ratio,
            4
        ),

        "suspicious_text_count": suspicious_text_count,

        "suspicious_text_keywords": matched_keywords,

        "payment_signal": payment_signal,

        "payment_keywords": payment_keyword_matches,

        "urgency_signal": urgency_signal,

        "urgency_keywords": urgency_matches,

        "security_signal": security_signal,

        "security_keywords": security_matches,
    }