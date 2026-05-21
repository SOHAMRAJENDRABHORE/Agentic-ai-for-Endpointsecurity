"""
Single point of contact with the LLM. Every bot uses this.

Designed so swapping Gemini for Groq / Ollama / Azure OpenAI later means
changing ONLY this file. The public API (`LLMClient.generate_json`) stays the same.
"""
from __future__ import annotations

import json
from typing import Any
from google import genai
from google.genai import types as genai_types

from .config import settings
from .logger import get_logger

log = get_logger(__name__)


class LLMClient:
    """Thin wrapper over Gemini. Returns parsed JSON when asked."""

    def __init__(self, model_name: str | None = None):
        if not settings.GEMINI_API_KEY:
            raise RuntimeError(
                "GEMINI_API_KEY not set. Copy .env.example to .env and add your key."
            )
        self.model_name = model_name or settings.GEMINI_MODEL
        self.client = genai.Client(api_key=settings.GEMINI_API_KEY)
        log.info(f"LLM client initialized with model={self.model_name}")

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Ask the LLM for JSON output. Returns parsed dict."""
        combined = f"{system_prompt}\n\n---\n\n{user_prompt}"
        text: str = ""
        try:
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=combined,
                config=genai_types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.2,
                ),
            )
            text = (response.text or "").strip()
            return json.loads(text)
        except json.JSONDecodeError as e:
            log.error(f"LLM returned invalid JSON: {e}. Raw: {text[:500]}")
            raise
        except Exception as e:
            log.error(f"LLM call failed: {e}")
            raise

    def generate_text(self, prompt: str) -> str:
        """For cases where we want free-form text, not JSON."""
        response = self.client.models.generate_content(
            model=self.model_name,
            contents=prompt,
        )
        return response.text or ""
