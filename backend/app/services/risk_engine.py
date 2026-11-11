from typing import Dict


def calculate_security_risk(
    prediction: Dict,
    domain_intelligence: Dict | None = None,
    page_analysis: Dict | None = None,
    brand_mismatch_evidence: list[Dict] | None = None,
    scoring_features: Dict | None = None,
) -> Dict:
    phishing_probability = float(
        prediction["phishing_probability"]
    )

    # `prediction.features` and probability remain the untouched model output.
    # Callers may provide narrower features for transparent heuristic scoring
    # (for example, excluding search query text from destination evidence).
    features = scoring_features if scoring_features is not None else prediction["features"]

    risk_points = 0
    reasons = []

    # --------------------------------------------------
    # 1. ML MODEL SIGNAL
    # --------------------------------------------------

    if phishing_probability >= 0.90:
        risk_points += 3
        reasons.append(
            "Machine-learning model detected a very high phishing probability."
        )

    elif phishing_probability >= 0.70:
        risk_points += 1
        reasons.append(
            "Machine-learning model detected elevated phishing probability."
        )

    elif phishing_probability >= 0.40:
        risk_points += 1
        reasons.append(
            "Machine-learning model detected moderate phishing probability."
        )

    # --------------------------------------------------
    # 2. HTTPS
    # --------------------------------------------------

    if features["IsHTTPS"] == 0:
        risk_points += 2
        reasons.append(
            "Website does not use HTTPS."
        )

    # --------------------------------------------------
    # 3. IP ADDRESS
    # --------------------------------------------------

    if features["IsDomainIP"] == 1:
        risk_points += 3
        reasons.append(
            "Website uses an IP address instead of a domain name."
        )

    # --------------------------------------------------
    # 4. SUSPICIOUS KEYWORDS
    # --------------------------------------------------

    suspicious_count = int(
        features.get("SuspiciousKeywordCount", 0)
    )

    if suspicious_count >= 4:
        risk_points += 3
        reasons.append(
            f"URL contains {suspicious_count} suspicious "
            "security-related keywords."
        )

    elif suspicious_count >= 2:
        risk_points += 2
        reasons.append(
            f"URL contains {suspicious_count} suspicious keywords."
        )

    elif suspicious_count == 1:
        risk_points += 1
        reasons.append(
            "URL contains a suspicious keyword."
        )

    # --------------------------------------------------
    # 5. OBFUSCATION
    # --------------------------------------------------

    if features.get("HasObfuscation", 0) == 1:
        risk_points += 2
        reasons.append(
            "URL contains encoded or obfuscated characters."
        )

    # --------------------------------------------------
    # 6. LONG PATH
    # --------------------------------------------------

    if features.get("PathLength", 0) >= 60:
        risk_points += 2
        reasons.append(
            "URL contains an unusually long path."
        )

    # --------------------------------------------------
    # 7. DOMAIN INTELLIGENCE
    # --------------------------------------------------

    domain_age_days = None

    if domain_intelligence:

        domain_age_days = domain_intelligence.get(
            "domain_age_days"
        )

        domain_age_risk = domain_intelligence.get(
            "domain_age_risk"
        )

        if domain_age_risk == "HIGH":
            risk_points += 3
            reasons.append(
                "Domain appears to be very recently registered."
            )

        elif domain_age_risk == "MEDIUM":
            risk_points += 1
            reasons.append(
                "Domain appears to be relatively recently registered."
            )

    # --------------------------------------------------
    # 8. PAGE-LEVEL PHISHING SIGNALS
    # --------------------------------------------------

    if page_analysis:
        password_fields = int(
            page_analysis.get("password_field_count", 0)
        )

        login_forms = int(
            page_analysis.get("login_form_count", 0)
        )

        external_forms = int(
            page_analysis.get("external_form_count", 0)
        )

        suspicious_text_count = int(
            page_analysis.get("suspicious_text_count", 0)
        )

        urgency_signal = int(
            page_analysis.get("urgency_signal", 0)
        )

        payment_signal = int(
            page_analysis.get("payment_signal", 0)
        )

        iframe_count = int(
            page_analysis.get("iframe_count", 0)
        )

        # Password/login form submitting externally
        if (
            password_fields > 0
            and login_forms > 0
            and external_forms > 0
        ):
            risk_points += 3
            reasons.append(
                "Login form with a password field submits "
                "to an external domain."
            )

        # Login form and password field
        elif password_fields > 0 and login_forms > 0:
            risk_points += 1
            reasons.append(
                "Page contains a login form with a password field."
            )

        # Suspicious wording
        if suspicious_text_count >= 3:
            risk_points += 2
            reasons.append(
                "Page contains multiple suspicious security-related phrases."
            )

        elif suspicious_text_count >= 1:
            risk_points += 1
            reasons.append(
                "Page contains suspicious security-related wording."
            )

        # Urgency wording
        if urgency_signal == 1:
            risk_points += 1
            reasons.append(
                "Page uses urgent or pressure-based language."
            )

        # Payment-related content
        if payment_signal == 1:
            risk_points += 1
            reasons.append(
                "Page contains payment-related language."
            )

        # Iframes are a weak signal by themselves
        if iframe_count >= 3:
            risk_points += 1
            reasons.append(
                "Page contains multiple embedded frames."
            )

    # Brand mismatch is a single supporting point, even if multiple brand
    # names are claimed. It cannot independently reach the HIGH threshold.
    if brand_mismatch_evidence:
        evidence = brand_mismatch_evidence[0]
        risk_points += 1
        reasons.append(
            f"{evidence['reason']} This is supporting evidence, not a standalone block signal."
        )

    # --------------------------------------------------
    # 9. FINAL RISK LEVEL
    # --------------------------------------------------

    if risk_points >= 6:
        risk_level = "HIGH"
        allowed = False

    elif risk_points >= 3:
        risk_level = "MEDIUM"
        allowed = True

    else:
        risk_level = "LOW"
        allowed = True

    return {
        "risk_level": risk_level,
        "allowed": allowed,
        "risk_points": risk_points,
        "reasons": reasons,
        "domain_age_days": domain_age_days,
    }
