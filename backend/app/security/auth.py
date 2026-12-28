"""Operator authentication and authorization middleware.

All privileged human-control mutations (emergency stop/resume, permissions,
agent pause/resume/suspend/unsuspend, attack reset, approval decisions, and
task pause/resume/cancel) require a valid X-Operator-Token header.
"""

from __future__ import annotations

import hmac
import os

from fastapi import Header, HTTPException

from app.config import settings


def get_expected_operator_token() -> str:
    # Read dynamically so tests can rotate/override OPERATOR_API_TOKEN via env.
    env_tok = os.getenv("OPERATOR_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    return settings.operator_api_token


def require_operator(
    x_operator_token: str | None = Header(default=None, alias="X-Operator-Token"),
) -> str:
    expected = get_expected_operator_token()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Operator authentication is not configured (set OPERATOR_API_TOKEN).",
        )
    if not x_operator_token:
        raise HTTPException(
            status_code=401,
            detail="Operator authentication required. Supply the X-Operator-Token header.",
        )
    if not hmac.compare_digest(x_operator_token.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=403,
            detail="Invalid operator token.",
        )
    return "operator-1"
