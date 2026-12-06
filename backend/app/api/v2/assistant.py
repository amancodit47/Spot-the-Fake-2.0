"""Generative AI & RAG Cybersecurity Analyst /api/v2/assistant endpoints (Module 3)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.api.v2.deps import get_v2_actor
from app.rag.rag_engine import CURATED_KNOWLEDGE_BASE, rag_engine
from app.schemas.v2 import AssistantChatRequest, AssistantChatResponse
from app.services.llm_provider import llm_provider

router = APIRouter(prefix="/api/v2/assistant", tags=["AI Analyst v2"])


@router.post("/chat", response_model=AssistantChatResponse)
def assistant_chat_endpoint(body: AssistantChatRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    return rag_engine.answer_question(
        question=body.question,
        account_id=account_id,
        assessment_id=body.assessment_id,
        incident_id=body.incident_id,
        include_report=body.include_report,
    )


@router.get("/knowledge")
def assistant_knowledge_endpoint():
    return {
        "active_provider": llm_provider.active_provider_name(),
        "curated_documents": [
            {"doc_id": d["doc_id"], "title": d["title"], "source_type": d["source_type"]}
            for d in CURATED_KNOWLEDGE_BASE
        ],
    }
