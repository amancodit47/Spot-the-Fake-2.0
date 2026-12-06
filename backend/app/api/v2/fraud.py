"""Banking & Financial Fraud Intelligence /api/v2/fraud endpoints (Module 4)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.api.v2.deps import get_v2_actor
from app.schemas.v2 import FinancialBrandCreateRequest, UPIScamRequest
from app.services.analytics.predictive_analytics import compute_fraud_analytics
from app.services.fraud.financial_brands import financial_brand_registry
from app.services.fraud.upi_scam_analyzer import analyze_upi_scam
from app.services.v2_store import gaai_repository

router = APIRouter(prefix="/api/v2/fraud", tags=["Financial Fraud v2"])


@router.post("/upi")
def analyze_upi_endpoint(body: UPIScamRequest, request: Request):
    account_id, actor = get_v2_actor(request)
    result = analyze_upi_scam(
        upi_id=body.upi_id,
        upi_uri=body.upi_uri,
        message=body.message,
        amount=body.amount,
    )
    if result["is_suspicious"]:
        gaai_repository.insert(
            "financial_fraud_events",
            {
                "risk_category": "High" if result["upi_scam_score"] >= 60 else "Medium",
                "risk_score": result["upi_scam_score"],
                "brands": [],
                "has_transaction_anomaly": False,
                "has_upi_scam": True,
                "extracted_vpas": result["extracted_vpas"],
            },
            account_id=account_id,
        )
        gaai_repository.append_audit_log(
            actor=actor,
            action="upi_scam_flagged",
            target_type="upi",
            target_id=(result["extracted_vpas"] or ["upi-message"])[0],
            outcome="flagged",
            details={"score": result["upi_scam_score"]},
            account_id=account_id,
        )
    return result


@router.get("/analytics")
def fraud_analytics_endpoint(request: Request):
    account_id, _ = get_v2_actor(request)
    return compute_fraud_analytics(account_id=account_id)


@router.get("/brands")
def list_financial_brands_endpoint():
    return {"brands": financial_brand_registry.list_brands()}


@router.post("/brands", status_code=201)
def register_financial_brand_endpoint(body: FinancialBrandCreateRequest, request: Request):
    account_id, actor = get_v2_actor(request, required_roles={"admin", "analyst"})
    saved = financial_brand_registry.register_brand(body.model_dump())
    gaai_repository.append_audit_log(
        actor=actor,
        action="financial_brand_registered",
        target_type="financial_brand",
        target_id=body.brand_id,
        outcome="success",
        details={"domains": body.official_domains, "sector": body.sector},
        account_id=account_id,
    )
    return {"brand": saved}


@router.get("/sample-transactions")
def sample_synthetic_transactions_endpoint():
    """Provide anonymized synthetic transaction fixtures for safe UI demonstration."""
    return {
        "disclaimer": "100% synthetic anonymized dataset for prototype evaluation; contains no real financial credentials.",
        "transactions": [
            {
                "transaction_id": "SYN-1001",
                "account_ref": "acct-demo-4821",
                "amount": 42.50,
                "timestamp": "2026-12-06T14:20:00Z",
                "location": "Mumbai, IN",
                "device_id": "dev-primary-01",
                "channel": "upi",
                "merchant_category": "groceries",
                "tx_frequency_1h": 1,
                "avg_historical_amount": 55.0,
                "is_new_device": False,
                "geo_distance_km": 4.0,
                "failed_auth_prior": 0,
            },
            {
                "transaction_id": "SYN-1002",
                "account_ref": "acct-demo-4821",
                "amount": 4850.00,
                "timestamp": "2026-12-06T02:41:00Z",
                "location": "Lagos, NG",
                "device_id": "dev-unseen-99",
                "channel": "upi",
                "merchant_category": "wire_transfer",
                "tx_frequency_1h": 9,
                "avg_historical_amount": 55.0,
                "is_new_device": True,
                "geo_distance_km": 4200.0,
                "failed_auth_prior": 4,
            },
            {
                "transaction_id": "SYN-1003",
                "account_ref": "acct-demo-4821",
                "amount": 115.00,
                "timestamp": "2026-12-06T18:05:00Z",
                "location": "Mumbai, IN",
                "device_id": "dev-primary-01",
                "channel": "card",
                "merchant_category": "utilities",
                "tx_frequency_1h": 1,
                "avg_historical_amount": 100.0,
                "is_new_device": False,
                "geo_distance_km": 8.0,
                "failed_auth_prior": 0,
            },
        ],
    }
