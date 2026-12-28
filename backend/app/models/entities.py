"""SQLAlchemy ORM models for AgentNexus AI.

All 16 required tables plus agent_messages and approval_requests for rich
collaboration traces and human-in-the-loop approvals.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(180), unique=True, nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(40), nullable=False, default="operator")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    agents: Mapped[list[Agent]] = relationship(back_populates="owner")


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True, index=True)
    role_title: Mapped[str] = mapped_column(String(100), nullable=False, default="Autonomous Agent")
    avatar: Mapped[str] = mapped_column(String(64), nullable=False, default="bot")
    accent_color: Mapped[str] = mapped_column(String(32), nullable=False, default="#06b6d4")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    owner_id: Mapped[str] = mapped_column(String(64), ForeignKey("users.id"), nullable=False, index=True)
    owner_name: Mapped[str] = mapped_column(String(120), nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    supported_task_types: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    restricted_actions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    availability_status: Mapped[str] = mapped_column(String(32), nullable=False, default="available", index=True)
    # available | busy | paused | unavailable | suspended
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unverified", index=True)
    # verified | pending | unverified | revoked
    is_suspended: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_paused: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_malicious_sim: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_seeded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reputation_score: Mapped[float] = mapped_column(Float, nullable=False, default=50.0, index=True)
    trust_debt: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    restriction_level: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    # none | elevated_review | restricted | quarantined
    completed_tasks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_tasks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    security_violations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_quality_sum: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    quality_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_active_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    owner: Mapped[User] = relationship(back_populates="agents")
    capabilities: Mapped[list[AgentCapability]] = relationship(
        back_populates="agent", cascade="all, delete-orphan", lazy="selectin"
    )
    permissions: Mapped[list[AgentPermission]] = relationship(
        back_populates="agent", cascade="all, delete-orphan", lazy="selectin"
    )


class AgentCapability(Base):
    __tablename__ = "agent_capabilities"
    __table_args__ = (UniqueConstraint("agent_id", "capability", name="uq_agent_capability"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    capability: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    proficiency: Mapped[float] = mapped_column(Float, nullable=False, default=0.8)
    description: Mapped[str] = mapped_column(String(240), nullable=False, default="")

    agent: Mapped[Agent] = relationship(back_populates="capabilities")


class AgentPermission(Base):
    __tablename__ = "agent_permissions"
    __table_args__ = (UniqueConstraint("agent_id", "permission", name="uq_agent_permission"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    permission: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    granted_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    agent: Mapped[Agent] = relationship(back_populates="permissions")


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    challenge_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False, default="code_quality")
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")
    # low | standard | high
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    # pending | running | paused | completed | rejected | cancelled | failed
    current_stage: Mapped[str] = mapped_column(String(64), nullable=False, default="queued")
    coordinator_agent_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("agents.id"), nullable=True)
    input_code: Mapped[str] = mapped_column(Text, nullable=False, default="")
    proposed_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    code_diff: Mapped[str | None] = mapped_column(Text, nullable=True)
    acceptance_criteria: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    discovery_rationale: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    final_report: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    ai_mode_used: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    ai_provenance: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    paused_after_stage: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_seeded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_attack_simulation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pause_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="operator-1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TaskAssignment(Base):
    __tablename__ = "task_assignments"
    __table_args__ = (
        UniqueConstraint("task_id", "agent_id", "role", name="uq_task_agent_role"),
        Index("ix_task_assignment_task", "task_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(String(64), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(48), nullable=False)
    # coordinator | developer | verifier | replacement_developer
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="assigned")
    # assigned | active | completed | rejected | replaced | cancelled
    match_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    selection_explanation: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    selected_by_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Contribution(Base):
    __tablename__ = "contributions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    stage: Mapped[str] = mapped_column(String(48), nullable=False)
    # analysis | discovery | implementation | verification | recovery | final_report
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(48), nullable=False, default="json")
    artifact_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    artifact_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    signed_envelope: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    signature_timestamp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action_context: Mapped[str] = mapped_column(String(64), nullable=False, default="contribution")
    signing_key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    signature_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    parent_contribution_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("contributions.id"), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    # pending | approved | rejected | informational
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    contribution_id: Mapped[str] = mapped_column(String(64), ForeignKey("contributions.id", ondelete="CASCADE"), nullable=False, index=True)
    verifier_agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id"), nullable=False)
    subject_agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    # approved | rejected
    quality_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    tests_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tests_passed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tests_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    test_details: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    security_checks: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    findings: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    criteria_results: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    execution_mode: Mapped[str] = mapped_column(String(48), nullable=False, default="safe_ast_evaluator")
    verification_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="primary")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Review(Base):
    __tablename__ = "reviews"
    __table_args__ = (
        Index(
            "uq_review_accepted_task_reviewer_target",
            "task_id",
            "reviewer_agent_id",
            "target_agent_id",
            unique=True,
            sqlite_where=text("status = 'accepted'"),
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    reviewer_agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rating: Mapped[float] = mapped_column(Float, nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="accepted", index=True)
    # accepted | rejected | flagged
    rejection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    suspicious_flags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    signature_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_simulated_attack: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ReputationEvent(Base):
    __tablename__ = "reputation_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    contribution_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    # task_verified | task_rejected | bad_work | security_violation | peer_review | seed | reset
    previous_score: Mapped[float] = mapped_column(Float, nullable=False)
    new_score: Mapped[float] = mapped_column(Float, nullable=False)
    delta: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_seeded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_simulated_attack: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TrustDebtEvent(Base):
    __tablename__ = "trust_debt_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    # failed_verification | bad_work | security_violation | impersonation | recovery | reset
    previous_debt: Mapped[float] = mapped_column(Float, nullable=False)
    new_debt: Mapped[float] = mapped_column(Float, nullable=False)
    delta: Mapped[float] = mapped_column(Float, nullable=False)
    restriction_level: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    is_simulated_attack: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # impersonation | replay_attack | fake_review | collusion_flag | bad_work | permission_denied | emergency_stop
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="high")
    # low | medium | high | critical
    claimed_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attributed_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    defense_action: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    resolved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_simulated_attack: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AttackRun(Base):
    __tablename__ = "attack_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    attack_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    # impersonation | fake_reviews | bad_work
    target_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attacker_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    defense_passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    # defended | partial | breached
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    request_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    response_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    reputation_impact: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    # agent | human | system | attacker
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(48), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SystemState(Base):
    __tablename__ = "system_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    emergency_stopped: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    stopped_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    stopped_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resumed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ProcessedNonce(Base):
    __tablename__ = "processed_nonces"

    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AgentMessage(Base):
    __tablename__ = "agent_messages"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    sender_agent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient_agent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    message_type: Mapped[str] = mapped_column(String(48), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    signature_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action_name: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)
    # pending | approved | denied
    decided_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
