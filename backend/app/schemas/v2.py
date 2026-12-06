"""Typed Pydantic v2 contracts for Spot the Fake 2.0 (GAAI-MMIS)."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


RiskCategory = Literal["Informational", "Low", "Medium", "High", "Critical"]
AutomationMode = Literal["advisory", "approval_based", "policy_based"]
IncidentStatus = Literal["open", "investigating", "awaiting_approval", "mitigated", "resolved", "false_positive"]


class EvidenceItem(BaseModel):
    modality: str
    indicator: str
    severity: RiskCategory
    weight: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    source: str
    details: dict[str, Any] = Field(default_factory=dict)


class ModalityFinding(BaseModel):
    modality: str
    status: Literal["analyzed", "skipped", "error"]
    score: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    signals: dict[str, Any] = Field(default_factory=dict)
    evidence: list[EvidenceItem] = Field(default_factory=list)


class RecommendedAction(BaseModel):
    action_id: str
    title: str
    action_type: str
    mode: AutomationMode
    reversible: bool = True
    requires_approval: bool = True
    executed_automatically: bool = False
    rationale: str


class ExplainableRiskAssessment(BaseModel):
    assessment_id: str
    overall_risk_score: float = Field(ge=0.0, le=100.0)
    risk_category: RiskCategory
    legacy_risk_level: Literal["LOW", "MEDIUM", "HIGH", "UNKNOWN"]
    model_confidence: float = Field(ge=0.0, le=1.0)
    anomaly_score: float = Field(ge=0.0, le=1.0)
    allowed: bool
    explanation: str
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    model_predictions: dict[str, Any] = Field(default_factory=dict)
    threat_intel_sources: list[str] = Field(default_factory=list)
    mitre_techniques: list[dict[str, str]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    created_at: str


class SecurityLogEntry(BaseModel):
    timestamp: str = Field(max_length=64)
    user_id: str = Field(max_length=128)
    ip_address: str = Field(max_length=64)
    country: str = Field(default="UNKNOWN", max_length=64)
    device_id: str = Field(default="unknown-device", max_length=128)
    event_type: str = Field(default="login", max_length=64)
    status: Literal["success", "failed", "blocked", "mfa_challenge"] = "success"


class TransactionRecord(BaseModel):
    transaction_id: str = Field(max_length=128)
    account_ref: str = Field(max_length=128)
    amount: float = Field(ge=0.0, le=1e9)
    timestamp: str = Field(max_length=64)
    location: str = Field(default="UNKNOWN", max_length=64)
    device_id: str = Field(default="device-1", max_length=128)
    channel: Literal["upi", "card", "netbanking", "wire", "wallet"] = "upi"
    merchant_category: str = Field(default="general", max_length=64)
    tx_frequency_1h: int = Field(default=1, ge=0, le=10000)
    avg_historical_amount: float = Field(default=100.0, ge=0.0, le=1e9)
    is_new_device: bool = False
    geo_distance_km: float = Field(default=0.0, ge=0.0, le=25000.0)
    failed_auth_prior: int = Field(default=0, ge=0, le=1000)


class EmailAnalysisRequest(BaseModel):
    sender: str = Field(default="", max_length=320)
    reply_to: str = Field(default="", max_length=320)
    subject: str = Field(default="", max_length=500)
    body: str = Field(min_length=1, max_length=50000)
    authentication_results: str = Field(default="", max_length=4000)
    attachment_names: list[str] = Field(default_factory=list, max_length=25)


class SMSAnalysisRequest(BaseModel):
    sender: str = Field(default="", max_length=128)
    message: str = Field(min_length=1, max_length=5000)


class ImageAnalysisRequest(BaseModel):
    image_base64: str = Field(min_length=16, max_length=8_000_000)
    claimed_url: str | None = Field(default=None, max_length=2048)
    ocr_text_override: str | None = Field(default=None, max_length=10000)


class DocumentAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str | None = Field(default=None, max_length=4_000_000)
    text_content: str | None = Field(default=None, max_length=100000)


class LogAnalysisRequest(BaseModel):
    logs: list[SecurityLogEntry] = Field(min_length=1, max_length=1000)


class TransactionAnalysisRequest(BaseModel):
    transactions: list[TransactionRecord] = Field(min_length=1, max_length=1000)


class UPIScamRequest(BaseModel):
    upi_id: str = Field(default="", max_length=256)
    upi_uri: str = Field(default="", max_length=2048)
    message: str = Field(default="", max_length=5000)
    amount: float | None = Field(default=None, ge=0.0, le=1e8)


class MultimodalAnalysisRequest(BaseModel):
    url: str | None = Field(default=None, max_length=2048)
    website_text: str | None = Field(default=None, max_length=50000)
    website_html: str | None = Field(default=None, max_length=100000)
    email: EmailAnalysisRequest | None = None
    sms: SMSAnalysisRequest | None = None
    image: ImageAnalysisRequest | None = None
    logs: list[SecurityLogEntry] | None = Field(default=None, max_length=1000)
    transactions: list[TransactionRecord] | None = Field(default=None, max_length=1000)
    document: DocumentAnalysisRequest | None = None
    upi: UPIScamRequest | None = None
    check_threat_intel: bool = True
    run_agents: bool = False
    automation_mode: AutomationMode = "approval_based"


class MultimodalAnalysisResponse(BaseModel):
    assessment: ExplainableRiskAssessment
    modalities: dict[str, ModalityFinding]
    correlations: list[str] = Field(default_factory=list)
    agent_execution_id: str | None = None


class AgentInvestigationRequest(BaseModel):
    payload: MultimodalAnalysisRequest
    max_steps: int = Field(default=15, ge=5, le=30)


class AgentStepResult(BaseModel):
    agent_name: str
    status: Literal["completed", "skipped", "failed", "timed_out"]
    duration_ms: float
    summary: str
    findings: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class AgentExecutionRecord(BaseModel):
    execution_id: str
    status: Literal["completed", "partial", "failed"]
    started_at: str
    completed_at: str
    total_duration_ms: float
    steps: list[AgentStepResult]
    assessment: ExplainableRiskAssessment
    incident_id: str | None = None
    report_markdown: str


class ThreatLookupRequest(BaseModel):
    indicator: str = Field(min_length=2, max_length=2048)
    indicator_type: Literal["auto", "url", "domain", "ip"] = "auto"


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    description: str = Field(default="", max_length=4000)
    severity: RiskCategory = "Medium"
    category: str = Field(default="phishing", max_length=64)
    assessment_id: str | None = Field(default=None, max_length=128)
    indicators: list[str] = Field(default_factory=list, max_length=30)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list, max_length=20)


class IncidentUpdateRequest(BaseModel):
    status: IncidentStatus | None = None
    severity: RiskCategory | None = None
    assigned_to: str | None = Field(default=None, max_length=128)
    resolution_notes: str | None = Field(default=None, max_length=2000)


class ResponseApprovalRequest(BaseModel):
    incident_id: str = Field(min_length=1, max_length=128)
    action_id: str = Field(min_length=1, max_length=128)
    action_type: str = Field(min_length=1, max_length=64)
    decision: Literal["approved", "rejected", "reverted"]
    notes: str = Field(default="", max_length=1000)


class FinancialBrandCreateRequest(BaseModel):
    brand_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_-]+$")
    display_name: str = Field(min_length=2, max_length=120)
    official_domains: list[str] = Field(min_length=1, max_length=20)
    sector: Literal["banking", "payments", "upi", "enterprise", "fintech"] = "banking"
    keywords: list[str] = Field(default_factory=list, max_length=20)


class AssistantChatRequest(BaseModel):
    question: str = Field(min_length=2, max_length=4000)
    assessment_id: str | None = Field(default=None, max_length=128)
    incident_id: str | None = Field(default=None, max_length=128)
    include_report: bool = False


class CitationItem(BaseModel):
    source_id: str
    source_type: str
    title: str
    excerpt: str
    score: float


class AssistantChatResponse(BaseModel):
    answer: str
    verified_evidence: list[str]
    ai_interpretation: str
    uncertainty_notes: list[str]
    citations: list[CitationItem]
    provider: str
    generated_report: str | None = None
