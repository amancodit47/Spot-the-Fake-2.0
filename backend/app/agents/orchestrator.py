"""LangGraph-compatible Multi-Agent Cybersecurity Orchestrator (Module 2).

Implements 10 specialized agents coordinated by a deterministic StateGraph runner
with typed state, per-agent timing, error isolation, loop prevention (max_steps),
and audit persistence.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable, TypedDict

from ml.anomaly_detection.transaction_model import transaction_anomaly_engine
from app.schemas.v2 import (
    AgentExecutionRecord,
    AgentStepResult,
    EvidenceItem,
    ModalityFinding,
    MultimodalAnalysisRequest,
)
from app.services.fraud.financial_brands import financial_brand_registry
from app.services.fraud.upi_scam_analyzer import analyze_upi_scam
from app.services.llm_provider import llm_provider
from app.services.multimodal.email_sms_analyzer import analyze_email, analyze_sms
from app.services.multimodal.image_analyzer import analyze_screenshot
from app.services.multimodal.log_analyzer import analyze_document, analyze_security_logs
from app.services.multimodal.pipeline import _sev, run_url_modality
from app.services.multimodal.text_analyzer import analyze_website_content
from app.services.response.incident_service import incident_service
from app.services.risk_engine_v2 import compute_explainable_assessment
from app.services.threat_intel.adapters import threat_intel_hub
from app.services.url_policy import is_trusted_loopback_url
from app.services.v2_store import gaai_repository, utc_now_iso


class AgentState(TypedDict, total=False):
    execution_id: str
    request: MultimodalAnalysisRequest
    account_id: str | None
    modalities: dict[str, ModalityFinding]
    model_predictions: dict[str, Any]
    threat_intel_summary: dict[str, Any] | None
    assessment: Any
    correlations: list[str]
    incident_id: str | None
    report_markdown: str
    steps: list[AgentStepResult]
    step_count: int
    max_steps: int


def _run_agent_node(
    state: AgentState,
    agent_name: str,
    fn: Callable[[AgentState], tuple[str, dict[str, Any]]],
) -> AgentState:
    if state.get("step_count", 0) >= state.get("max_steps", 15):
        state["steps"].append(AgentStepResult(
            agent_name=agent_name,
            status="skipped",
            duration_ms=0.0,
            summary="Skipped due to max_steps loop-prevention guardrail.",
        ))
        return state

    state["step_count"] = state.get("step_count", 0) + 1
    start = time.perf_counter()
    try:
        summary, findings = fn(state)
        elapsed = round((time.perf_counter() - start) * 1000, 2)
        state["steps"].append(AgentStepResult(
            agent_name=agent_name,
            status="completed",
            duration_ms=elapsed,
            summary=summary,
            findings=findings,
        ))
    except Exception as exc:
        elapsed = round((time.perf_counter() - start) * 1000, 2)
        state["steps"].append(AgentStepResult(
            agent_name=agent_name,
            status="failed",
            duration_ms=elapsed,
            summary=f"{agent_name} encountered a recoverable error.",
            error=str(exc),
        ))
    return state


def _url_intelligence_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    target_url = req.url
    if not target_url and "email" in state["modalities"]:
        urls = state["modalities"]["email"].signals.get("embedded_urls", [])
        if urls:
            target_url = urls[0]["url"]
    if not target_url:
        return "No URL supplied for URL investigation.", {"skipped": True}
    finding, pred = run_url_modality(target_url)
    state["modalities"]["url"] = finding
    state["model_predictions"]["url_model"] = pred
    return finding.summary, {"score": finding.score, "domain": finding.signals.get("domain")}


def _phishing_detection_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    if not (req.website_text or req.website_html):
        return "No website content/DOM provided.", {"skipped": True}
    res = analyze_website_content(url=req.url, website_text=req.website_text, website_html=req.website_html)
    state["modalities"]["website_content"] = ModalityFinding(
        modality="website_content",
        status="analyzed",
        score=res["score"],
        confidence=res["confidence"],
        summary="; ".join(res["indicators"][:2]),
        signals=res,
        evidence=[
            EvidenceItem(
                modality="website_content",
                indicator=ind,
                severity=_sev(res["score"]),
                weight=round(res["score"] / max(1, len(res["indicators"])), 2),
                confidence=res["confidence"],
                source="PhishingDetectionAgent",
            )
            for ind in res["indicators"][:3]
        ] if res["score"] >= 20 else [],
    )
    state["model_predictions"]["website_nlp"] = res["nlp_prediction"]
    return f"Website phishing score {res['score']}/100.", {"score": res["score"], "brands": len(res["brand_impersonation"])}


def _visual_intelligence_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    if not req.image:
        return "No screenshot submitted for visual inspection.", {"skipped": True}
    res = analyze_screenshot(req.image.image_base64, req.image.claimed_url or req.url, req.image.ocr_text_override)
    state["modalities"]["image"] = ModalityFinding(
        modality="image",
        status="analyzed",
        score=res["score"],
        confidence=res["confidence"],
        summary="; ".join(res["indicators"][:2]),
        signals=res,
        evidence=[
            EvidenceItem(
                modality="image",
                indicator=ind,
                severity=_sev(res["score"]),
                weight=round(res["score"] / max(1, len(res["indicators"])), 2),
                confidence=res["confidence"],
                source="VisualIntelligenceAgent",
            )
            for ind in res["indicators"][:3]
        ] if res["score"] >= 18 else [],
    )
    return f"Screenshot visual score {res['score']}/100 (OCR={res['ocr_engine']}).", {"score": res["score"], "login_ui": res["visual_geometry"]["login_ui_likely"]}


def _email_security_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    outputs: dict[str, Any] = {}
    if req.email:
        eres = analyze_email(
            sender=req.email.sender,
            reply_to=req.email.reply_to,
            subject=req.email.subject,
            body=req.email.body,
            authentication_results=req.email.authentication_results,
            attachment_names=req.email.attachment_names,
        )
        state["modalities"]["email"] = ModalityFinding(
            modality="email",
            status="analyzed",
            score=eres["score"],
            confidence=eres["confidence"],
            summary="; ".join(eres["indicators"][:2]),
            signals=eres,
            evidence=[
                EvidenceItem(
                    modality="email",
                    indicator=ind,
                    severity=_sev(eres["score"]),
                    weight=round(eres["score"] / max(1, len(eres["indicators"])), 2),
                    confidence=eres["confidence"],
                    source="EmailSecurityAgent",
                )
                for ind in eres["indicators"][:4]
            ] if eres["score"] >= 20 else [],
        )
        outputs["email_score"] = eres["score"]
    if req.sms:
        sres = analyze_sms(sender=req.sms.sender, message=req.sms.message)
        state["modalities"]["sms"] = ModalityFinding(
            modality="sms",
            status="analyzed",
            score=sres["score"],
            confidence=sres["confidence"],
            summary="; ".join(sres["indicators"][:2]),
            signals=sres,
            evidence=[
                EvidenceItem(
                    modality="sms",
                    indicator=ind,
                    severity=_sev(sres["score"]),
                    weight=round(sres["score"] / max(1, len(sres["indicators"])), 2),
                    confidence=sres["confidence"],
                    source="EmailSecurityAgent",
                )
                for ind in sres["indicators"][:3]
            ] if sres["score"] >= 20 else [],
        )
        outputs["sms_score"] = sres["score"]
    if req.document:
        dres = analyze_document(req.document.filename, req.document.content_base64, req.document.text_content)
        state["modalities"]["document"] = ModalityFinding(
            modality="document",
            status="analyzed",
            score=dres["score"],
            confidence=dres["confidence"],
            summary="; ".join(dres["indicators"][:2]),
            signals=dres,
        )
        outputs["document_score"] = dres["score"]
    if not outputs:
        return "No email, SMS, or document evidence submitted.", {"skipped": True}
    return f"Messaging/document inspection completed: {outputs}.", outputs


def _behavioral_analysis_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    if not req.logs:
        return "No authentication logs submitted.", {"skipped": True}
    lres = analyze_security_logs([e.model_dump() for e in req.logs])
    state["modalities"]["logs"] = ModalityFinding(
        modality="logs",
        status="analyzed",
        score=lres["score"],
        confidence=lres["confidence"],
        summary="; ".join(lres["indicators"][:2]),
        signals=lres,
        evidence=[
            EvidenceItem(
                modality="logs",
                indicator=ind,
                severity=_sev(lres["score"]),
                weight=round(lres["score"] / max(1, len(lres["indicators"])), 2),
                confidence=lres["confidence"],
                source="BehavioralAnalysisAgent",
            )
            for ind in lres["indicators"][:3]
        ] if lres["score"] >= 20 else [],
    )
    return f"Analyzed {lres['total_events']} log events; behavioral score {lres['score']}/100.", {"anomalies": len(lres["anomalies"])}


def _financial_fraud_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    outputs: dict[str, Any] = {}
    if req.transactions:
        tres = transaction_anomaly_engine.score_batch([t.model_dump() for t in req.transactions])
        tx_score = round(tres["max_anomaly_score"] * 100.0, 2)
        state["modalities"]["transactions"] = ModalityFinding(
            modality="transactions",
            status="analyzed",
            score=tx_score,
            confidence=0.84,
            summary=f"{tres['flagged_count']}/{tres['total_analyzed']} flagged transactions.",
            signals=tres,
        )
        state["model_predictions"]["transaction_anomaly"] = {
            "max_anomaly_score": tres["max_anomaly_score"],
            "flagged_count": tres["flagged_count"],
        }
        outputs["tx_flagged"] = tres["flagged_count"]
    if req.upi:
        ures = analyze_upi_scam(req.upi.upi_id, req.upi.upi_uri, req.upi.message, req.upi.amount)
        state["modalities"]["upi"] = ModalityFinding(
            modality="upi",
            status="analyzed",
            score=ures["upi_scam_score"],
            confidence=0.80,
            summary="; ".join(ures["indicators"][:2]),
            signals=ures,
        )
        outputs["upi_score"] = ures["upi_scam_score"]
    if not outputs:
        return "No financial transaction or UPI evidence submitted.", {"skipped": True}
    return f"Financial fraud analysis completed: {outputs}.", outputs


def _threat_intelligence_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    req = state["request"]
    target = req.url
    if not target and "email" in state["modalities"]:
        urls = state["modalities"]["email"].signals.get("embedded_urls", [])
        if urls:
            target = urls[0]["url"]
    if not target or is_trusted_loopback_url(target) or not req.check_threat_intel:
        return "External/IOC lookup skipped for this payload.", {"skipped": True}
    summary = threat_intel_hub.lookup_indicator(target, "url")
    state["threat_intel_summary"] = summary
    return (
        f"Queried {len(summary['providers_queried'])} threat intel source(s); hits={summary['malicious_hit_count']}.",
        {"hits": summary["malicious_hit_count"], "providers": summary["providers_queried"]},
    )


def _risk_assessment_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    assessment, correlations = compute_explainable_assessment(
        modalities=state["modalities"],
        model_predictions=state["model_predictions"],
        threat_intel_summary=state.get("threat_intel_summary"),
        automation_mode=state["request"].automation_mode,
    )
    state["assessment"] = assessment
    state["correlations"] = correlations
    gaai_repository.insert("threat_assessments", assessment.model_dump(), account_id=state.get("account_id"))
    return (
        f"Consolidated Risk={assessment.risk_category} ({assessment.overall_risk_score}/100, confidence={assessment.model_confidence}).",
        {"risk_score": assessment.overall_risk_score, "risk_category": assessment.risk_category},
    )


def _incident_response_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    assessment = state["assessment"]
    if assessment.risk_category in {"High", "Critical"}:
        req = state["request"]
        indicators = []
        if req.url:
            indicators.append(req.url)
        if req.email and req.email.sender:
            indicators.append(req.email.sender)
        inc = incident_service.create_incident(
            title=f"Agentic {assessment.risk_category} Threat Detected ({assessment.overall_risk_score:.0f}/100)",
            description=assessment.explanation,
            severity=assessment.risk_category,
            category="financial_fraud" if ("transactions" in state["modalities"] or "upi" in state["modalities"]) else "phishing",
            assessment_id=assessment.assessment_id,
            indicators=indicators,
            recommended_actions=[a.model_dump() for a in assessment.recommended_actions],
            actor="IncidentResponseAgent",
            account_id=state.get("account_id"),
        )
        state["incident_id"] = inc["incident_id"]
        return (
            f"Opened approval-gated incident {inc['incident_id']} with {len(assessment.recommended_actions)} controlled action(s).",
            {"incident_id": inc["incident_id"]},
        )
    return "Risk below incident-escalation threshold; advisory telemetry recorded.", {"escalated": False}


def _reporting_agent(state: AgentState) -> tuple[str, dict[str, Any]]:
    assessment = state["assessment"]
    steps_md = "\n".join(
        f"- **{s.agent_name}** (`{s.status}`, {s.duration_ms} ms): {s.summary}"
        for s in state["steps"]
    )
    mitre_md = ", ".join(f"{m['id']} ({m['name']})" for m in assessment.mitre_techniques) or "None mapped"
    fallback_report = (
        f"# Spot the Fake 2.0 — GAAI-MMIS Multi-Agent Investigation Report\n\n"
        f"- **Assessment ID:** `{assessment.assessment_id}`\n"
        f"- **Risk Score:** `{assessment.overall_risk_score}/100` (**{assessment.risk_category}**)\n"
        f"- **Model Confidence:** `{assessment.model_confidence}` | **Anomaly Score:** `{assessment.anomaly_score}`\n"
        f"- **MITRE ATT&CK:** {mitre_md}\n"
        f"- **Incident:** `{state.get('incident_id') or 'Not escalated'}`\n\n"
        f"## Consolidated Explanation\n{assessment.explanation}\n\n"
        f"## Agent Execution Trace\n{steps_md}\n\n"
        f"## Limitations\n" + "\n".join(f"- {l}" for l in assessment.limitations)
    )
    report_text, provider = llm_provider.synthesize(
        "Summarize the verified multi-agent investigation report concisely without changing any risk score or fabricating facts.",
        fallback_report,
        fallback_report,
    )
    state["report_markdown"] = report_text
    return f"Generated structured investigation report via {provider}.", {"provider": provider}


class AgentOrchestrator:
    """Deterministic multi-agent graph orchestrator with typed state and loop guards."""

    GRAPH_NODES: list[tuple[str, Callable[[AgentState], tuple[str, dict[str, Any]]]]] = [
        ("EmailSecurityAgent", _email_security_agent),
        ("URLIntelligenceAgent", _url_intelligence_agent),
        ("PhishingDetectionAgent", _phishing_detection_agent),
        ("VisualIntelligenceAgent", _visual_intelligence_agent),
        ("BehavioralAnalysisAgent", _behavioral_analysis_agent),
        ("FinancialFraudAgent", _financial_fraud_agent),
        ("ThreatIntelligenceAgent", _threat_intelligence_agent),
        ("RiskAssessmentAgent", _risk_assessment_agent),
        ("IncidentResponseAgent", _incident_response_agent),
        ("ReportingAgent", _reporting_agent),
    ]

    def run_investigation(
        self,
        request: MultimodalAnalysisRequest,
        max_steps: int = 15,
        account_id: str | None = None,
    ) -> AgentExecutionRecord:
        exec_id = f"exec-{uuid.uuid4().hex[:10]}"
        started_at = utc_now_iso()
        t0 = time.perf_counter()

        state: AgentState = {
            "execution_id": exec_id,
            "request": request,
            "account_id": account_id,
            "modalities": {},
            "model_predictions": {},
            "threat_intel_summary": None,
            "correlations": [],
            "incident_id": None,
            "report_markdown": "",
            "steps": [],
            "step_count": 0,
            "max_steps": max_steps,
        }

        for agent_name, fn in self.GRAPH_NODES:
            state = _run_agent_node(state, agent_name, fn)

        total_ms = round((time.perf_counter() - t0) * 1000, 2)
        has_failure = any(s.status == "failed" for s in state["steps"])
        record = AgentExecutionRecord(
            execution_id=exec_id,
            status="partial" if has_failure else "completed",
            started_at=started_at,
            completed_at=utc_now_iso(),
            total_duration_ms=total_ms,
            steps=state["steps"],
            assessment=state["assessment"],
            incident_id=state.get("incident_id"),
            report_markdown=state.get("report_markdown", ""),
        )
        gaai_repository.insert("agent_executions", record.model_dump(), account_id=account_id)
        return record


agent_orchestrator = AgentOrchestrator()
