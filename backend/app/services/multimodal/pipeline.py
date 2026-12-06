"""Unified Multimodal Threat Detection Pipeline (Module 1)."""

from __future__ import annotations

from typing import Any

from ml.anomaly_detection.transaction_model import transaction_anomaly_engine
from ml.inference.url_model import url_phishing_model
from app.schemas.v2 import (
    EvidenceItem,
    ModalityFinding,
    MultimodalAnalysisRequest,
    MultimodalAnalysisResponse,
    RiskCategory,
)
from app.services.domain_intelligence import get_domain_intelligence, get_registered_domain
from app.services.fraud.financial_brands import financial_brand_registry
from app.services.fraud.upi_scam_analyzer import analyze_upi_scam
from app.services.multimodal.email_sms_analyzer import analyze_email, analyze_sms
from app.services.multimodal.image_analyzer import analyze_screenshot
from app.services.multimodal.log_analyzer import analyze_document, analyze_security_logs
from app.services.multimodal.text_analyzer import analyze_website_content
from app.services.risk_engine_v2 import compute_explainable_assessment
from app.services.search_url_policy import risk_features_for_url
from app.services.threat_intel.adapters import threat_intel_hub
from app.services.url_policy import is_trusted_loopback_url
from app.services.url_privacy import sanitize_url_for_analysis
from app.services.v2_store import gaai_repository


def _sev(score: float) -> RiskCategory:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Informational"


def run_url_modality(raw_url: str) -> tuple[ModalityFinding, dict[str, Any]]:
    if is_trusted_loopback_url(raw_url):
        finding = ModalityFinding(
            modality="url",
            status="analyzed",
            score=0.0,
            confidence=0.95,
            summary="Loopback development destination excluded from remote phishing scoring.",
            signals={"loopback": True, "url": raw_url},
            evidence=[],
        )
        return finding, {"phishing_probability": 0.0, "loopback": True}

    safe_url = sanitize_url_for_analysis(raw_url)
    if not safe_url:
        raise ValueError("Invalid URL provided for multimodal analysis.")

    pred = url_phishing_model.predict(safe_url)
    scoring_features, search_context = risk_features_for_url(safe_url, pred["features"])
    domain_intel = get_domain_intelligence(safe_url)
    brand_hits = financial_brand_registry.detect_impersonation(url=safe_url)

    prob = float(pred["phishing_probability"])
    score = prob * 62.0
    evidence: list[EvidenceItem] = []

    if prob >= 0.70:
        evidence.append(EvidenceItem(
            modality="url",
            indicator=f"URL phishing ML model probability {prob:.2f}",
            severity=_sev(prob * 100),
            weight=round(prob * 62.0, 2),
            confidence=0.88,
            source="url_phishing_model",
            details={"url": safe_url},
        ))

    if scoring_features.get("IsHTTPS", 1) == 0:
        score += 14.0
        evidence.append(EvidenceItem(
            modality="url",
            indicator="Destination does not use HTTPS transport",
            severity="Medium",
            weight=14.0,
            confidence=0.98,
            source="url_features",
        ))
    if scoring_features.get("IsDomainIP", 0) == 1:
        score += 22.0
        evidence.append(EvidenceItem(
            modality="url",
            indicator="URL uses a literal IP address instead of a registered domain",
            severity="High",
            weight=22.0,
            confidence=0.98,
            source="url_features",
        ))

    if domain_intel.get("domain_age_risk") == "HIGH":
        score += 22.0
        evidence.append(EvidenceItem(
            modality="url",
            indicator=f"Recently registered domain ({domain_intel.get('domain_age_days')} days old)",
            severity="High",
            weight=22.0,
            confidence=0.90,
            source="rdap_domain_intelligence",
        ))
    elif domain_intel.get("domain_age_risk") == "MEDIUM":
        score += 10.0

    if brand_hits:
        score += 18.0
        evidence.append(EvidenceItem(
            modality="url",
            indicator=brand_hits[0]["reason"],
            severity="High",
            weight=18.0,
            confidence=0.84,
            source="financial_brand_registry",
            details=brand_hits[0],
        ))

    final_score = round(min(100.0, score), 2)
    finding = ModalityFinding(
        modality="url",
        status="analyzed",
        score=final_score,
        confidence=0.88 if domain_intel.get("registration_available") else 0.78,
        summary=f"URL risk {final_score:.1f}/100 (ML p={prob:.2f}, domain={domain_intel.get('domain') or 'unknown'}).",
        signals={
            "sanitized_url": safe_url,
            "domain": domain_intel.get("domain"),
            "phishing_probability": prob,
            "domain_age_risk": domain_intel.get("domain_age_risk"),
            "domain_age_days": domain_intel.get("domain_age_days"),
            "brand_impersonation": brand_hits,
            "search_context": search_context,
        },
        evidence=evidence,
    )
    return finding, {"phishing_probability": prob, "domain_intelligence": domain_intel}


def execute_multimodal_pipeline(
    request: MultimodalAnalysisRequest,
    account_id: str | None = None,
) -> MultimodalAnalysisResponse:
    modalities: dict[str, ModalityFinding] = {}
    model_predictions: dict[str, Any] = {}
    primary_url = request.url

    if request.url:
        url_finding, url_pred = run_url_modality(request.url)
        modalities["url"] = url_finding
        model_predictions["url_model"] = url_pred

    if request.website_text or request.website_html:
        web_res = analyze_website_content(
            url=primary_url,
            website_text=request.website_text,
            website_html=request.website_html,
        )
        modalities["website_content"] = ModalityFinding(
            modality="website_content",
            status="analyzed",
            score=web_res["score"],
            confidence=web_res["confidence"],
            summary="; ".join(web_res["indicators"][:2]),
            signals=web_res,
            evidence=[
                EvidenceItem(
                    modality="website_content",
                    indicator=ind,
                    severity=_sev(web_res["score"]),
                    weight=round(web_res["score"] / max(1, len(web_res["indicators"])), 2),
                    confidence=web_res["confidence"],
                    source="website_nlp_dom_analyzer",
                )
                for ind in web_res["indicators"][:4]
            ] if web_res["score"] >= 20 else [],
        )
        model_predictions["website_nlp"] = web_res["nlp_prediction"]

    if request.image:
        img_res = analyze_screenshot(
            image_base64=request.image.image_base64,
            claimed_url=request.image.claimed_url or primary_url,
            ocr_text_override=request.image.ocr_text_override,
        )
        modalities["image"] = ModalityFinding(
            modality="image",
            status="analyzed",
            score=img_res["score"],
            confidence=img_res["confidence"],
            summary="; ".join(img_res["indicators"][:2]),
            signals=img_res,
            evidence=[
                EvidenceItem(
                    modality="image",
                    indicator=ind,
                    severity=_sev(img_res["score"]),
                    weight=round(img_res["score"] / max(1, len(img_res["indicators"])), 2),
                    confidence=img_res["confidence"],
                    source="opencv_visual_ocr_analyzer",
                )
                for ind in img_res["indicators"][:3]
            ] if img_res["score"] >= 18 else [],
        )
        model_predictions["visual_analyzer"] = img_res["visual_geometry"]

    if request.email:
        email_res = analyze_email(
            sender=request.email.sender,
            reply_to=request.email.reply_to,
            subject=request.email.subject,
            body=request.email.body,
            authentication_results=request.email.authentication_results,
            attachment_names=request.email.attachment_names,
        )
        modalities["email"] = ModalityFinding(
            modality="email",
            status="analyzed",
            score=email_res["score"],
            confidence=email_res["confidence"],
            summary="; ".join(email_res["indicators"][:2]),
            signals=email_res,
            evidence=[
                EvidenceItem(
                    modality="email",
                    indicator=ind,
                    severity=_sev(email_res["score"]),
                    weight=round(email_res["score"] / max(1, len(email_res["indicators"])), 2),
                    confidence=email_res["confidence"],
                    source="email_security_analyzer",
                )
                for ind in email_res["indicators"][:4]
            ] if email_res["score"] >= 20 else [],
        )
        model_predictions["email_nlp"] = email_res["nlp_prediction"]
        if not primary_url and email_res.get("embedded_urls"):
            primary_url = email_res["embedded_urls"][0]["url"]

    if request.sms:
        sms_res = analyze_sms(sender=request.sms.sender, message=request.sms.message)
        modalities["sms"] = ModalityFinding(
            modality="sms",
            status="analyzed",
            score=sms_res["score"],
            confidence=sms_res["confidence"],
            summary="; ".join(sms_res["indicators"][:2]),
            signals=sms_res,
            evidence=[
                EvidenceItem(
                    modality="sms",
                    indicator=ind,
                    severity=_sev(sms_res["score"]),
                    weight=round(sms_res["score"] / max(1, len(sms_res["indicators"])), 2),
                    confidence=sms_res["confidence"],
                    source="sms_smishing_analyzer",
                )
                for ind in sms_res["indicators"][:4]
            ] if sms_res["score"] >= 20 else [],
        )
        model_predictions["sms_nlp"] = sms_res["nlp_prediction"]

    if request.logs:
        log_dicts = [entry.model_dump() for entry in request.logs]
        log_res = analyze_security_logs(log_dicts)
        modalities["logs"] = ModalityFinding(
            modality="logs",
            status="analyzed",
            score=log_res["score"],
            confidence=log_res["confidence"],
            summary="; ".join(log_res["indicators"][:2]),
            signals=log_res,
            evidence=[
                EvidenceItem(
                    modality="logs",
                    indicator=ind,
                    severity=_sev(log_res["score"]),
                    weight=round(log_res["score"] / max(1, len(log_res["indicators"])), 2),
                    confidence=log_res["confidence"],
                    source="behavioral_log_analyzer",
                )
                for ind in log_res["indicators"][:4]
            ] if log_res["score"] >= 20 else [],
        )

    if request.transactions:
        tx_dicts = [tx.model_dump() for tx in request.transactions]
        tx_res = transaction_anomaly_engine.score_batch(tx_dicts)
        tx_score = round(tx_res["max_anomaly_score"] * 100.0, 2)
        flagged_reasons = [
            r["reasons"][0] for r in tx_res["results"] if r.get("flagged") and r.get("reasons")
        ]
        modalities["transactions"] = ModalityFinding(
            modality="transactions",
            status="analyzed",
            score=tx_score,
            confidence=0.84,
            summary=f"{tx_res['flagged_count']}/{tx_res['total_analyzed']} anomalous transaction(s) (max={tx_res['max_anomaly_score']:.2f}).",
            signals=tx_res,
            evidence=[
                EvidenceItem(
                    modality="transactions",
                    indicator=reason,
                    severity=_sev(tx_score),
                    weight=round(tx_score / max(1, len(flagged_reasons)), 2),
                    confidence=0.84,
                    source="transaction_isolation_forest_rf",
                )
                for reason in list(dict.fromkeys(flagged_reasons))[:4]
            ],
        )
        model_predictions["transaction_anomaly"] = {
            "max_anomaly_score": tx_res["max_anomaly_score"],
            "flagged_count": tx_res["flagged_count"],
        }

    if request.upi:
        upi_res = analyze_upi_scam(
            upi_id=request.upi.upi_id,
            upi_uri=request.upi.upi_uri,
            message=request.upi.message,
            amount=request.upi.amount,
        )
        modalities["upi"] = ModalityFinding(
            modality="upi",
            status="analyzed",
            score=upi_res["upi_scam_score"],
            confidence=0.80,
            summary="; ".join(upi_res["indicators"][:2]),
            signals=upi_res,
            evidence=[
                EvidenceItem(
                    modality="upi",
                    indicator=ind,
                    severity=_sev(upi_res["upi_scam_score"]),
                    weight=round(upi_res["upi_scam_score"] / max(1, len(upi_res["indicators"])), 2),
                    confidence=0.80,
                    source="upi_fraud_analyzer",
                )
                for ind in upi_res["indicators"][:3]
            ] if upi_res["upi_scam_score"] >= 20 else [],
        )

    if request.document:
        doc_res = analyze_document(
            filename=request.document.filename,
            content_base64=request.document.content_base64,
            text_content=request.document.text_content,
        )
        modalities["document"] = ModalityFinding(
            modality="document",
            status="analyzed",
            score=doc_res["score"],
            confidence=doc_res["confidence"],
            summary="; ".join(doc_res["indicators"][:2]),
            signals=doc_res,
            evidence=[
                EvidenceItem(
                    modality="document",
                    indicator=ind,
                    severity=_sev(doc_res["score"]),
                    weight=round(doc_res["score"] / max(1, len(doc_res["indicators"])), 2),
                    confidence=doc_res["confidence"],
                    source="safe_document_inspector",
                )
                for ind in doc_res["indicators"][:3]
            ] if doc_res["score"] >= 20 else [],
        )

    if not modalities:
        raise ValueError("Provide at least one analysis modality (url, email, sms, image, website_text, logs, transactions, upi, or document).")

    intel_summary = None
    if request.check_threat_intel and primary_url and not is_trusted_loopback_url(primary_url):
        try:
            intel_summary = threat_intel_hub.lookup_indicator(primary_url, "url")
        except Exception:
            intel_summary = None

    assessment, correlations = compute_explainable_assessment(
        modalities=modalities,
        model_predictions=model_predictions,
        threat_intel_summary=intel_summary,
        automation_mode=request.automation_mode,
    )

    # Persist telemetry for RAG, Predictive Analytics, and Auditability
    assessment_dict = assessment.model_dump()
    gaai_repository.insert("threat_assessments", assessment_dict, account_id=account_id)
    gaai_repository.insert(
        "multimodal_analysis",
        {
            "assessment_id": assessment.assessment_id,
            "modality_keys": list(modalities.keys()),
            "overall_risk_score": assessment.overall_risk_score,
            "risk_category": assessment.risk_category,
            "correlations": correlations,
            "domain": get_registered_domain(primary_url) if primary_url else None,
        },
        account_id=account_id,
    )
    gaai_repository.insert(
        "model_predictions",
        {"assessment_id": assessment.assessment_id, "predictions": model_predictions},
        account_id=account_id,
    )

    # Record recurring threat indicators & financial fraud events when risk >= Medium
    if assessment.risk_category in {"Medium", "High", "Critical"}:
        brands_hit = []
        for f in modalities.values():
            for b in f.signals.get("brand_impersonation", []):
                if isinstance(b, dict) and b.get("display_name"):
                    brands_hit.append(b["display_name"])
        mitre_ids = [m["id"] for m in assessment.mitre_techniques]
        if primary_url and not is_trusted_loopback_url(primary_url):
            dom = get_registered_domain(primary_url)
            if dom:
                threat_intel_hub.record_indicator(
                    indicator=dom,
                    indicator_type="domain",
                    severity=assessment.risk_category,
                    source="multimodal_pipeline",
                    brands=brands_hit,
                    mitre_ids=mitre_ids,
                )
        if "transactions" in modalities or "upi" in modalities or brands_hit:
            gaai_repository.insert(
                "financial_fraud_events",
                {
                    "assessment_id": assessment.assessment_id,
                    "risk_category": assessment.risk_category,
                    "risk_score": assessment.overall_risk_score,
                    "brands": brands_hit,
                    "has_transaction_anomaly": "transactions" in modalities,
                    "has_upi_scam": "upi" in modalities,
                    "domain": get_registered_domain(primary_url) if primary_url else None,
                },
                account_id=account_id,
            )

    return MultimodalAnalysisResponse(
        assessment=assessment,
        modalities=modalities,
        correlations=correlations,
    )
