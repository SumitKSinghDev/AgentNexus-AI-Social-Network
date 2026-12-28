"""Typed response serialization helpers. Private keys are NEVER exposed."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import (
    Agent,
    AgentMessage,
    ApprovalRequest,
    AttackRun,
    AuditLog,
    Contribution,
    ReputationEvent,
    Review,
    SecurityIncident,
    Task,
    TaskAssignment,
    TrustDebtEvent,
    VerificationResult,
)


def serialize_agent(agent: Agent, *, include_recent_activity: bool = False, db: Session | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": agent.id,
        "name": agent.name,
        "role_title": agent.role_title,
        "avatar": agent.avatar,
        "accent_color": agent.accent_color,
        "description": agent.description,
        "owner_id": agent.owner_id,
        "owner_name": agent.owner_name,
        "public_key": agent.public_key,
        "key_fingerprint": agent.key_fingerprint,
        "supported_task_types": agent.supported_task_types or [],
        "restricted_actions": agent.restricted_actions or [],
        "availability_status": agent.availability_status,
        "verification_status": agent.verification_status,
        "is_suspended": agent.is_suspended,
        "is_paused": agent.is_paused,
        "is_malicious_sim": agent.is_malicious_sim,
        "is_seeded": agent.is_seeded,
        "reputation_score": round(float(agent.reputation_score), 2),
        "trust_debt": round(float(agent.trust_debt), 2),
        "restriction_level": agent.restriction_level,
        "completed_tasks": agent.completed_tasks,
        "failed_tasks": agent.failed_tasks,
        "security_violations": agent.security_violations,
        "last_active_at": agent.last_active_at.isoformat() if agent.last_active_at else None,
        "created_at": agent.created_at.isoformat() if agent.created_at else None,
        "capabilities": [
            {"capability": c.capability, "proficiency": round(c.proficiency, 2), "description": c.description}
            for c in agent.capabilities
        ],
        "permissions": [
            {
                "permission": p.permission,
                "granted": p.granted,
                "is_sensitive": p.is_sensitive,
                "granted_by": p.granted_by,
            }
            for p in agent.permissions
        ],
    }
    if include_recent_activity and db is not None:
        recent_contribs = (
            db.query(Contribution)
            .filter(Contribution.agent_id == agent.id)
            .order_by(Contribution.created_at.desc())
            .limit(8)
            .all()
        )
        recent_rep = (
            db.query(ReputationEvent)
            .filter(ReputationEvent.agent_id == agent.id)
            .order_by(ReputationEvent.created_at.desc())
            .limit(8)
            .all()
        )
        data["recent_activity"] = [
            {
                "id": c.id,
                "type": f"contribution:{c.stage}",
                "summary": c.summary,
                "task_id": c.task_id,
                "verification_status": c.verification_status,
                "created_at": c.created_at.isoformat(),
            }
            for c in recent_contribs
        ] + [
            {
                "id": r.id,
                "type": f"reputation:{r.event_type}",
                "summary": f"{r.previous_score:.1f} → {r.new_score:.1f} ({r.delta:+.1f}): {r.reason}",
                "task_id": r.task_id,
                "verification_status": "approved" if r.delta >= 0 else "rejected",
                "created_at": r.created_at.isoformat(),
            }
            for r in recent_rep
        ]
        data["recent_activity"].sort(key=lambda x: x["created_at"], reverse=True)
        data["recent_activity"] = data["recent_activity"][:10]
    return data


def serialize_contribution(c: Contribution) -> dict[str, Any]:
    return {
        "id": c.id,
        "task_id": c.task_id,
        "agent_id": c.agent_id,
        "stage": c.stage,
        "summary": c.summary,
        "artifact_type": c.artifact_type,
        "artifact_payload": c.artifact_payload,
        "artifact_hash": c.artifact_hash,
        "signature": c.signature,
        "signed_envelope": c.signed_envelope or {},
        "signature_timestamp": c.signature_timestamp,
        "action_context": c.action_context,
        "signing_key_fingerprint": c.signing_key_fingerprint,
        "signature_verified": c.signature_verified,
        "nonce": c.nonce,
        "parent_contribution_id": c.parent_contribution_id,
        "verification_status": c.verification_status,
        "created_at": c.created_at.isoformat() if c.created_at else None,
    }


def serialize_verification(v: VerificationResult) -> dict[str, Any]:
    return {
        "id": v.id,
        "task_id": v.task_id,
        "contribution_id": v.contribution_id,
        "verifier_agent_id": v.verifier_agent_id,
        "subject_agent_id": v.subject_agent_id,
        "verdict": v.verdict,
        "quality_score": v.quality_score,
        "tests_total": v.tests_total,
        "tests_passed": v.tests_passed,
        "tests_failed": v.tests_failed,
        "test_details": v.test_details or [],
        "security_checks": v.security_checks or [],
        "findings": v.findings or [],
        "criteria_results": v.criteria_results or [],
        "execution_mode": v.execution_mode,
        "verification_tier": v.verification_tier,
        "created_at": v.created_at.isoformat() if v.created_at else None,
    }


def serialize_task_summary(task: Task) -> dict[str, Any]:
    return {
        "id": task.id,
        "title": task.title,
        "description": task.description,
        "challenge_id": task.challenge_id,
        "task_type": task.task_type,
        "risk_level": task.risk_level,
        "status": task.status,
        "current_stage": task.current_stage,
        "coordinator_agent_id": task.coordinator_agent_id,
        "ai_mode_used": task.ai_mode_used,
        "ai_provenance": task.ai_provenance or {},
        "paused_after_stage": task.paused_after_stage,
        "is_seeded": task.is_seeded,
        "is_attack_simulation": task.is_attack_simulation,
        "cancel_requested": task.cancel_requested,
        "pause_requested": task.pause_requested,
        "final_report": task.final_report or {},
        "created_by": task.created_by,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "updated_at": task.updated_at.isoformat() if task.updated_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }


def serialize_task_detail(db: Session, task: Task) -> dict[str, Any]:
    base = serialize_task_summary(task)
    assignments = db.query(TaskAssignment).filter(TaskAssignment.task_id == task.id).all()
    contribs = (
        db.query(Contribution)
        .filter(Contribution.task_id == task.id)
        .order_by(Contribution.created_at.asc())
        .all()
    )
    verifications = (
        db.query(VerificationResult)
        .filter(VerificationResult.task_id == task.id)
        .order_by(VerificationResult.created_at.asc())
        .all()
    )
    messages = (
        db.query(AgentMessage)
        .filter(AgentMessage.task_id == task.id)
        .order_by(AgentMessage.created_at.asc())
        .all()
    )
    base.update(
        {
            "input_code": task.input_code,
            "proposed_code": task.proposed_code,
            "code_diff": task.code_diff,
            "acceptance_criteria": task.acceptance_criteria or [],
            "discovery_rationale": task.discovery_rationale or {},
            "assignments": [
                {
                    "agent_id": a.agent_id,
                    "role": a.role,
                    "status": a.status,
                    "match_score": a.match_score,
                    "selection_explanation": a.selection_explanation,
                    "selected_by_agent_id": a.selected_by_agent_id,
                    "assigned_at": a.assigned_at.isoformat() if a.assigned_at else None,
                }
                for a in assignments
            ],
            "contributions": [serialize_contribution(c) for c in contribs],
            "verifications": [serialize_verification(v) for v in verifications],
            "messages": [
                {
                    "id": m.id,
                    "sender_agent_id": m.sender_agent_id,
                    "recipient_agent_id": m.recipient_agent_id,
                    "message_type": m.message_type,
                    "content": m.content,
                    "metadata": m.metadata_json or {},
                    "signature_verified": m.signature_verified,
                    "created_at": m.created_at.isoformat() if m.created_at else None,
                }
                for m in messages
            ],
        }
    )
    return base


def serialize_review(r: Review) -> dict[str, Any]:
    return {
        "id": r.id,
        "task_id": r.task_id,
        "reviewer_agent_id": r.reviewer_agent_id,
        "target_agent_id": r.target_agent_id,
        "rating": r.rating,
        "comment": r.comment,
        "status": r.status,
        "rejection_reason": r.rejection_reason,
        "suspicious_flags": r.suspicious_flags or [],
        "signature_verified": r.signature_verified,
        "is_simulated_attack": r.is_simulated_attack,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def serialize_reputation_event(e: ReputationEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "agent_id": e.agent_id,
        "task_id": e.task_id,
        "contribution_id": e.contribution_id,
        "event_type": e.event_type,
        "previous_score": e.previous_score,
        "new_score": e.new_score,
        "delta": e.delta,
        "reason": e.reason,
        "breakdown": e.breakdown or {},
        "is_seeded": e.is_seeded,
        "is_simulated_attack": e.is_simulated_attack,
        "created_at": e.created_at.isoformat() if e.created_at else None,
    }


def serialize_trust_debt_event(e: TrustDebtEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "agent_id": e.agent_id,
        "task_id": e.task_id,
        "event_type": e.event_type,
        "previous_debt": e.previous_debt,
        "new_debt": e.new_debt,
        "delta": e.delta,
        "restriction_level": e.restriction_level,
        "reason": e.reason,
        "is_simulated_attack": e.is_simulated_attack,
        "created_at": e.created_at.isoformat() if e.created_at else None,
    }


def serialize_incident(i: SecurityIncident) -> dict[str, Any]:
    return {
        "id": i.id,
        "incident_type": i.incident_type,
        "severity": i.severity,
        "claimed_agent_id": i.claimed_agent_id,
        "attributed_agent_id": i.attributed_agent_id,
        "task_id": i.task_id,
        "summary": i.summary,
        "defense_action": i.defense_action,
        "evidence": i.evidence or {},
        "resolved": i.resolved,
        "is_simulated_attack": i.is_simulated_attack,
        "created_at": i.created_at.isoformat() if i.created_at else None,
    }


def serialize_attack_run(a: AttackRun) -> dict[str, Any]:
    return {
        "id": a.id,
        "attack_type": a.attack_type,
        "target_agent_id": a.target_agent_id,
        "attacker_agent_id": a.attacker_agent_id,
        "defense_passed": a.defense_passed,
        "status": a.status,
        "summary": a.summary,
        "request_payload": a.request_payload or {},
        "response_payload": a.response_payload or {},
        "evidence": a.evidence or {},
        "reputation_impact": a.reputation_impact or {},
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


def serialize_audit(row: AuditLog) -> dict[str, Any]:
    return {
        "seq": row.seq,
        "event_id": row.event_id,
        "actor_type": row.actor_type,
        "actor_id": row.actor_id,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "details": row.details or {},
        "prev_hash": row.prev_hash,
        "entry_hash": row.entry_hash,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def serialize_approval(row: ApprovalRequest) -> dict[str, Any]:
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "task_id": row.task_id,
        "action_name": row.action_name,
        "reason": row.reason,
        "status": row.status,
        "decided_by": row.decided_by,
        "decision_note": row.decision_note,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
    }
