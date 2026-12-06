"""Offline MITRE ATT&CK technique knowledge base and threat-signal mapper."""

from __future__ import annotations

from typing import Any


MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1566": {
        "id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries send deceptive messages or links to trick users into revealing credentials or executing payloads.",
    },
    "T1566.001": {
        "id": "T1566.001",
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Targeted emails containing malicious or script-laden document attachments.",
    },
    "T1566.002": {
        "id": "T1566.002",
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Links directing victims to credential-harvesting or fake financial login portals.",
    },
    "T1598": {
        "id": "T1598",
        "name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "description": "Social engineering aimed at eliciting OTPs, PINs, CVVs, or account details.",
    },
    "T1583.001": {
        "id": "T1583.001",
        "name": "Acquire Infrastructure: Domains",
        "tactic": "Resource Development",
        "description": "Registration of lookalike, newly created, or typosquatted banking/enterprise domains.",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion / Initial Access",
        "description": "Abuse of compromised credentials or account takeover across new devices or locations.",
    },
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Repeated failed authentication attempts attempting to guess or stuff credentials.",
    },
    "T1657": {
        "id": "T1657",
        "name": "Financial Theft",
        "tactic": "Impact",
        "description": "Fraudulent payment requests, UPI collect scams, or unauthorized high-value financial transfers.",
    },
}


def map_findings_to_mitre(signals: dict[str, Any]) -> list[dict[str, str]]:
    techniques: list[str] = []
    if signals.get("email_phishing") or signals.get("sms_phishing"):
        techniques.append("T1566")
    if signals.get("risky_attachments"):
        techniques.append("T1566.001")
    if signals.get("phishing_url"):
        techniques.append("T1566.002")
    if signals.get("otp_or_credential_lure"):
        techniques.append("T1598")
    if signals.get("brand_impersonation") or signals.get("new_domain"):
        techniques.append("T1583.001")
    if signals.get("account_takeover"):
        techniques.append("T1078")
    if signals.get("brute_force"):
        techniques.append("T1110")
    if signals.get("financial_fraud"):
        techniques.append("T1657")
    return [MITRE_TECHNIQUES[tid] for tid in dict.fromkeys(techniques) if tid in MITRE_TECHNIQUES]
