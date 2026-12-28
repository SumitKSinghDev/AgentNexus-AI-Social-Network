"""Gemini API integration with deterministic local execution fallback.

Uses lightweight httpx calls against the Gemini REST API so there are no heavy
SDK dependency issues. When AI_MODE=local or GEMINI_API_KEY is unset, the app
operates cleanly in deterministic offline mode.
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from app.config import settings


def _extract_json_object(text: str) -> dict[str, Any] | None:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


async def generate_gemini_json(prompt: str) -> dict[str, Any] | None:
    """Call Gemini API if configured; return None to fall back cleanly to local mode."""
    if settings.effective_ai_mode != "gemini":
        return None

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.gemini_model}:generateContent"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    try:
        async with httpx.AsyncClient(timeout=settings.gemini_timeout_seconds) as client:
            resp = await client.post(
                url,
                params={"key": settings.gemini_api_key},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                return None
            parts = candidates[0].get("content", {}).get("parts") or []
            if not parts:
                return None
            return _extract_json_object(parts[0].get("text", ""))
    except (httpx.HTTPError, ValueError, KeyError, IndexError):
        return None
