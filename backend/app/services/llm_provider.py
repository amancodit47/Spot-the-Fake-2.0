"""Configurable LLM provider abstraction with deterministic grounded fallback."""

from __future__ import annotations

import os
from typing import Any

import httpx


class LLMProvider:
    """Supports OpenAI, local Ollama, or deterministic grounded local synthesis."""

    def active_provider_name(self) -> str:
        if os.getenv("OPENAI_API_KEY", "").strip():
            return f"openai:{os.getenv('OPENAI_MODEL', 'gpt-4o-mini').strip()}"
        if os.getenv("OLLAMA_BASE_URL", "").strip():
            return f"ollama:{os.getenv('OLLAMA_MODEL', 'llama3.1').strip()}"
        return "local_evidence_synthesizer"

    def synthesize(
        self,
        system_prompt: str,
        user_prompt: str,
        fallback_answer: str,
        timeout_seconds: float = 8.0,
    ) -> tuple[str, str]:
        openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        if openai_key:
            model = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
            base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
            try:
                with httpx.Client(timeout=timeout_seconds) as client:
                    resp = client.post(
                        f"{base_url}/chat/completions",
                        headers={
                            "Authorization": f"Bearer {openai_key}",
                            "Content-Type": "application/json",
                        },
                        json={
                            "model": model,
                            "temperature": 0.2,
                            "max_tokens": 700,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                if resp.status_code == 200:
                    content = resp.json()["choices"][0]["message"]["content"].strip()
                    if content:
                        return content, f"openai:{model}"
            except Exception:
                pass

        ollama_url = os.getenv("OLLAMA_BASE_URL", "").strip()
        if ollama_url:
            model = os.getenv("OLLAMA_MODEL", "llama3.1").strip()
            try:
                with httpx.Client(timeout=timeout_seconds) as client:
                    resp = client.post(
                        f"{ollama_url.rstrip('/')}/api/chat",
                        json={
                            "model": model,
                            "stream": False,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                if resp.status_code == 200:
                    content = resp.json().get("message", {}).get("content", "").strip()
                    if content:
                        return content, f"ollama:{model}"
            except Exception:
                pass

        return fallback_answer, "local_evidence_synthesizer"


llm_provider = LLMProvider()
