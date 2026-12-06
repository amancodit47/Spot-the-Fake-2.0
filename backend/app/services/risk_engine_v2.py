"""Explainable Multimodal Risk Engine v2 (Module 8).

Combines URL, domain, page/text, screenshot/visual, email/SMS, log, transaction,
UPI, and threat intelligence findings into a calibrated 0-100 risk score without
double-counting correlated signals or letting an LLM override security scoring.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.schemas.v2 import (
    AutomationMode,
    EvidenceItem,
    ExplainableRiskAssessment,
    ModalityFinding,
    RecommendedAction,
    RiskCategory,
)
from app.services.threat_intel.mitre_attack import map_findings_to_mitre
from app.services.v2_store import utc_now_iso


def score_to_category(score: float) -> tuple[RiskCategory, str, bool]:
    if score >= 80.0:
        return "Critical", "HIGH", False
    if score >= 60.0:
        return "High", "HIGH", False
    if score >= 40.0:
        return "Medium", "MEDIUM", True
    if score >= 20.0:
        return "Low", "LOW", True
    return "Informational", "LOW", True


def _build_recommendations(
    category: RiskCategory,
    modalities: dict[str, ModalityFinding],
    automation_mode: AutomationMode,
) -> list[RecommendedAction]:
    actions: list[RecommendedAction] = []
    if category in {"High", "Critical"}:
        if "url" in modalities or "image" in modalities:
            actions.append(RecommendedAction(
                action_id="act-warn-browser",
                title="Display browser protection warning",
                action_type="browser_warning",
                mode=automation_mode,
                reversible=True,
                requires_approval=(automation_mode != "policy_based"),
                executed_automatically=(automation_mode == "policy_based"),
                rationale="High-risk phishing or brand impersonation indicators warrant immediate user warning.",
            ))
            actions.append(RecommendedAction(
                action_id="act-block-domain",
                title="Propose adding domain to local protection blocklist",
                action_type="propose_blocklist_entry",
                mode="approval_based",
                reversible=True,
                requires_approval=True,
                executed_automatically=False,
                rationale="Domain blocking requires explicit administrator approval to prevent false-positive disruption.",
            ))
        if "email" in modalities or "sms" in modalities:
            actions.append(RecommendedAction(
                action_id="act-quarantine-msg",
                title="Flag message and open phishing incident",
                action_type="create_security_incident",
                mode=automation_mode,
                reversible=True,
                requires_approval=(automation_mode == "advisory"),
                executed_automatically=(automation_mode == "policy_based"),
                rationale="Preserve sanitized indicators for analyst triage and user advisory.",
            ))
        if "transactions" in modalities or "upi" in modalities:
            actions.append(RecommendedAction(
                action_id="act-escalate-fraud",
                title="Escalate anomalous payment activity to fraud-review team",
                action_type="escalate_fraud_review",
                mode="approval_based",
                reversible=True,
                requires_approval=True,
                executed_automatically=False,
                rationale="Financial escalations require authorized fraud analyst review; autonomous account locks are prohibited.",
            ))
        if "logs" in modalities:
            actions.append(RecommendedAction(
                action_id="act-stepup-auth",
                title="Recommend step-up MFA and credential reset advisory",
                action_type="recommend_credential_reset",
                mode="advisory",
                reversible=True,
                requires_approval=True,
                executed_automatically=False,
                rationale="Account takeover or brute-force indicators suggest user credential hygiene review.",
            ))
    elif category == "Medium":
        actions.append(RecommendedAction(
            action_id="act-monitor-watch",
            title="Monitor indicator and require secondary verification",
            action_type="advisory_monitoring",
            mode="advisory",
            reversible=True,
            requires_approval=False,
            executed_automatically=False,
            rationale="Moderate risk signals observed; continue monitoring without hard blocking.",
        ))
    else:
        actions.append(RecommendedAction(
            action_id="act-log-baseline",
            title="Record assessment in security audit trail",
            action_type="audit_record",
            mode=automation_mode,
            reversible=True,
            requires_approval=False,
            executed_automatically=(automation_mode == "policy_based"),
            rationale="Low or informational risk; retain telemetry for baseline analytics.",
        ))
    return actions


def compute_explainable_assessment(
    modalities: dict[str, ModalityFinding],
    model_predictions: dict[str, Any],
    threat_intel_summary: dict[str, Any] | None = None,
    automation_mode: AutomationMode = "approval_based",
) -> tuple[ExplainableRiskAssessment, list[str]]:
    """Aggregate independent modality findings with anti-double-counting and corroboration rules."""
    evidence_items: list[EvidenceItem] = []
    correlations: list[str] = []
    limitations: list[str] = []

    for finding in modalities.values():
        evidence_items.extend(finding.evidence)

    # Anti-double-counting weights: pick strongest signal per risk dimension
    url_score = modalities["url"].score if "url" in modalities else 0.0
    text_score = modalities["website_content"].score if "website_content" in modalities else 0.0
    image_score = modalities["image"].score if "image" in modalities else 0.0
    email_score = modalities["email"].score if "email" in modalities else 0.0
    sms_score = modalities["sms"].score if "sms" in modalities else 0.0
    log_score = modalities["logs"].score if "logs" in modalities else 0.0
    tx_score = modalities["transactions"].score if "transactions" in modalities else 0.0
    upi_score = modalities["upi"].score if "upi" in modalities else 0.0
    doc_score = modalities["document"].score if "document" in modalities else 0.0
    intel_score = float(threat_intel_summary.get("reputation_score", 0.0)) if threat_intel_summary else 0.0

    # Visual-only guardrail: visual similarity alone cannot push risk into High/Critical
    has_non_visual_corroboration = any(
        s >= 35.0 for s in (url_score, text_score, email_score, sms_score, intel_score)
    )
    effective_image_score = image_score if has_non_visual_corroboration else min(image_score, 35.0)
    if "image" in modalities and not has_non_visual_corroboration:
        limitations.append(
            "Visual similarity alone without domain, page, or reputation corroboration is supporting evidence only and insufficient proof of fraud."
        )

    # Deduplicate overlapping phishing-channel scores (take peak + weighted corroboration)
    phishing_channel_scores = sorted(
        [s for s in (url_score, text_score, effective_image_score, email_score, sms_score, doc_score) if s > 0],
        reverse=True,
    )
    phishing_component = 0.0
    if phishing_channel_scores:
        phishing_component = phishing_channel_scores[0]
        for extra in phishing_channel_scores[1:3]:
            phishing_component += extra * 0.22

    behavioral_component = max(log_score, tx_score, upi_score)
    if tx_score > 0 and log_score > 0:
        behavioral_component += min(tx_score, log_score) * 0.25

    intel_component = intel_score * 0.45

    # Combine primary vector + secondary cross-domain reinforcement
    ordered_components = sorted(
        [c for c in (phishing_component, behavioral_component, intel_component) if c > 0],
        reverse=True,
    )
    composite = 0.0
    if ordered_components:
        composite = ordered_components[0] + sum(c * 0.30 for c in ordered_components[1:])

    # Cross-modal correlation narratives
    if url_score >= 45 and effective_image_score >= 30:
        correlations.append("Cross-modal match: suspicious URL/domain correlates with visual/OCR credential interface.")
        composite += 6.0
    if email_score >= 45 and url_score >= 45:
        correlations.append("Cross-modal match: social-engineering email embeds a high-risk phishing URL.")
    if log_score >= 40 and tx_score >= 45:
        correlations.append("Cross-modal match: authentication anomalies align with high-risk transaction behavior (ATO indicator).")
        composite += 8.0
    if intel_score >= 35:
        correlations.append("Threat intelligence hit reinforces locally computed risk indicators.")

    overall_risk_score = round(min(100.0, composite), 2)
    risk_category, legacy_risk_level, allowed = score_to_category(overall_risk_score)

    # Separate model confidence from risk score
    confidences = [f.confidence for f in modalities.values() if f.status == "analyzed" and f.confidence > 0]
    base_conf = sum(confidences) / len(confidences) if confidences else 0.35
    coverage_bonus = min(0.15, max(0, len(confidences) - 1) * 0.05)
    model_confidence = round(min(0.98, base_conf + coverage_bonus), 3)

    anomaly_score = round(min(1.0, max(log_score, tx_score) / 100.0), 4)

    mitre_signals = {
        "email_phishing": email_score >= 45,
        "sms_phishing": sms_score >= 45,
        "risky_attachments": bool(modalities.get("email") and modalities["email"].signals.get("risky_attachments")),
        "phishing_url": url_score >= 45,
        "otp_or_credential_lure": (text_score >= 40 or email_score >= 40 or sms_score >= 40),
        "brand_impersonation": any(
            bool(f.signals.get("brand_impersonation")) for f in modalities.values()
        ),
        "new_domain": bool(
            modalities.get("url") and modalities["url"].signals.get("domain_age_risk") == "HIGH"
        ),
        "account_takeover": log_score >= 45,
        "brute_force": any("failed" in e.indicator.lower() for e in evidence_items),
        "financial_fraud": tx_score >= 50 or upi_score >= 45,
    }
    mitre_techniques = map_findings_to_mitre(mitre_signals)

    if not threat_intel_summary or not threat_intel_summary.get("providers_queried"):
        limitations.append("External threat intelligence providers were not configured or skipped; assessment relies on local ML models and internal IOC store.")
    if "transactions" in modalities:
        limitations.append("Transaction anomaly scores are calibrated against a synthetic PaySim-style baseline, not live customer account history.")

    threat_sources = (
        threat_intel_summary.get("providers_queried", []) if threat_intel_summary else []
    ) or ["local_url_model", "local_nlp_model"]

    top_reasons = [f"[{m.modality}] {m.summary}" for m in modalities.values() if m.status == "analyzed"]
    explanation = (
        f"Overall {risk_category} risk ({overall_risk_score:.1f}/100, confidence {model_confidence:.2f}) "
        f"derived deterministically across {len(modalities)} modality(ies). "
        + (" ".join(top_reasons[:3]))
    ).strip()

    recommended_actions = _build_recommendations(risk_category, modalities, automation_mode)

    assessment = ExplainableRiskAssessment(
        assessment_id=f"asmt-{uuid.uuid4().hex[:12]}",
        overall_risk_score=overall_risk_score,
        risk_category=risk_category,
        legacy_risk_level=legacy_risk_level,
        model_confidence=model_confidence,
        anomaly_score=anomaly_score,
        allowed=allowed,
        explanation=explanation,
        evidence_items=evidence_items[:30],
        model_predictions=model_predictions,
        threat_intel_sources=threat_sources,
        mitre_techniques=mitre_techniques,
        limitations=limitations,
        recommended_actions=recommended_actions,
        created_at=utc_now_iso(),
    )
    return assessment, correlations
