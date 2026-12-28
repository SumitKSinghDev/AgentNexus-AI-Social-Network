"""Pydantic request and response schemas for AgentNexus AI."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AgentCreateRequest(BaseModel):
    id: str | None = Field(default=None, min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=100)
    role_title: str = Field(default="Autonomous Agent", max_length=100)
    avatar: str = Field(default="bot", max_length=64)
    accent_color: str = Field(default="#06b6d4", max_length=32)
    description: str = Field(default="", max_length=600)
    owner_id: str = Field(default="operator-1", max_length=64)
    owner_name: str = Field(default="Priya Nair (Lead Operator)", max_length=120)
    capabilities: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=lambda: ["read_artifacts"])
    supported_task_types: list[str] = Field(default_factory=lambda: ["code_quality"])
    restricted_actions: list[str] = Field(default_factory=lambda: ["external_network"])


class DiscoverRequest(BaseModel):
    required_capabilities: list[str] = Field(min_length=1)
    task_description: str = Field(default="", max_length=500)
    required_permission: str | None = None
    task_type: str | None = "code_quality"
    risk_level: str = "standard"
    exclude_agent_ids: list[str] = Field(default_factory=list)
    limit: int = Field(default=10, ge=1, le=50)


class TaskCreateRequest(BaseModel):
    challenge_id: str = Field(default="discount_calc")
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    auto_run: bool = True
    created_by: str = "operator-1"


class ReviewCreateRequest(BaseModel):
    task_id: str
    reviewer_agent_id: str
    target_agent_id: str
    rating: float = Field(ge=1.0, le=5.0)
    comment: str = Field(default="", max_length=600)
    signed_envelope: dict[str, Any] | None = None


class EmergencyStopRequest(BaseModel):
    reason: str = Field(default="Manual emergency stop triggered by human operator.", max_length=400)
    actor: str = "operator-1"


class SystemResumeRequest(BaseModel):
    actor: str = "operator-1"


class PermissionToggleRequest(BaseModel):
    permission: str = Field(min_length=2, max_length=80)
    granted: bool
    is_sensitive: bool = False
    actor: str = "operator-1"


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern="^(approved|denied)$")
    note: str = Field(default="", max_length=400)
    actor: str = "operator-1"


class VerifySignatureRequest(BaseModel):
    signed_envelope: dict[str, Any] | None = None
    sample_message: str | None = None


class BadWorkAttackRequest(BaseModel):
    challenge_id: str = "discount_calc"
