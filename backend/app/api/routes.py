"""All REST API endpoints for AgentNexus AI."""

from __future__ import annotations

import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.agents.challenges import list_challenges_public
from app.api.schemas import (
    AgentCreateRequest,
    ApprovalDecisionRequest,
    BadWorkAttackRequest,
    DiscoverRequest,
    EmergencyStopRequest,
    PermissionToggleRequest,
    ReviewCreateRequest,
    SystemResumeRequest,
    TaskCreateRequest,
    VerifySignatureRequest,
)
from app.api.serializers import (
    serialize_agent,
    serialize_approval,
    serialize_attack_run,
    serialize_audit,
    serialize_contribution,
    serialize_incident,
    serialize_reputation_event,
    serialize_review,
    serialize_task_detail,
    serialize_task_summary,
    serialize_trust_debt_event,
    serialize_verification,
)
from app.attacks.simulator import (
    reset_attack_environment,
    run_all_attacks,
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
)
from app.config import settings
from app.database import get_db
from app.models import (
    Agent,
    AgentCapability,
    AgentPermission,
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
    User,
    VerificationResult,
    utcnow,
)
from app.security.audit import append_audit_log, verify_audit_chain
from app.security.auth import require_operator
from app.security.crypto import sign_envelope, verify_signed_envelope
from app.security.integrity import verify_single_contribution, verify_task_contributions_integrity
from app.security.keystore import ensure_agent_keypair, load_private_key_pem
from app.security.permissions import PermissionDeniedError, assert_system_active, get_system_state
from app.services.collaboration import (
    WorkflowHaltedError,
    create_collaboration_task,
    run_collaboration_workflow,
)
from app.services.discovery import discover_agents
from app.services.reputation import (
    WEIGHTS,
    compute_reputation_breakdown,
    submit_peer_review,
)
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api")


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug[:48] or f"agent-{uuid.uuid4().hex[:6]}"


@router.get("/auth/operator-verify")
def verify_operator_token(operator: str = Depends(require_operator)) -> dict[str, Any]:
    return {"authenticated": True, "operator": operator}


@router.get("/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "app": settings.app_name,
        "ai_mode": settings.effective_ai_mode,
        "gemini_model": settings.gemini_model if settings.effective_ai_mode == "gemini" else None,
    }


@router.get("/dashboard")
def get_dashboard(db: Session = Depends(get_db)) -> dict[str, Any]:
    agents = db.query(Agent).all()
    tasks = db.query(Task).order_by(Task.created_at.desc()).all()
    contributions = db.query(Contribution).count()
    verified_contribs = db.query(Contribution).filter(Contribution.verification_status == "approved").count()
    incidents = db.query(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(10).all()
    attacks = db.query(AttackRun).order_by(AttackRun.created_at.desc()).all()
    audits = db.query(AuditLog).order_by(AuditLog.seq.desc()).limit(14).all()
    sys_state = get_system_state(db)

    core_agents = [a for a in agents if not a.is_malicious_sim]
    avg_rep = round(sum(a.reputation_score for a in core_agents) / len(core_agents), 2) if core_agents else 50.0
    active_collabs = sum(1 for t in tasks if t.status in {"pending", "running", "paused"})

    defended_attacks = sum(1 for a in attacks if a.defense_passed)
    attack_rate = round((defended_attacks / len(attacks)) * 100.0, 1) if attacks else None

    # Reputation trend series for Recharts (last 20 reputation events for core agents)
    rep_events = (
        db.query(ReputationEvent)
        .filter(ReputationEvent.agent_id.in_(["sentinel", "forge", "veritas"]))
        .order_by(ReputationEvent.created_at.asc())
        .limit(45)
        .all()
    )
    trend_points: list[dict[str, Any]] = []
    latest_scores = {"sentinel": 50.0, "forge": 50.0, "veritas": 50.0}
    for idx, ev in enumerate(rep_events):
        if ev.agent_id in latest_scores:
            latest_scores[ev.agent_id] = round(ev.new_score, 2)
        trend_points.append(
            {
                "step": idx + 1,
                "label": f"#{idx + 1}",
                "sentinel": latest_scores["sentinel"],
                "forge": latest_scores["forge"],
                "veritas": latest_scores["veritas"],
                "event": ev.event_type,
            }
        )

    return {
        "system": {
            "emergency_stopped": sys_state.emergency_stopped,
            "stopped_reason": sys_state.stopped_reason,
            "stopped_by": sys_state.stopped_by,
            "stopped_at": sys_state.stopped_at.isoformat() if sys_state.stopped_at else None,
            "ai_mode": settings.effective_ai_mode,
            "gemini_model": settings.gemini_model,
        },
        "metrics": {
            "registered_agents": len(agents),
            "verified_agents": sum(1 for a in agents if a.verification_status == "verified"),
            "active_collaborations": active_collabs,
            "total_tasks": len(tasks),
            "total_contributions": contributions,
            "verified_contributions": verified_contribs,
            "average_reputation": avg_rep,
            "security_incidents": db.query(SecurityIncident).count(),
            "attack_runs": len(attacks),
            "attack_defended": defended_attacks,
            "attack_defense_rate_pct": attack_rate,
            "pending_approvals": db.query(ApprovalRequest).filter(ApprovalRequest.status == "pending").count(),
        },
        "recent_workflows": [serialize_task_summary(t) for t in tasks[:6]],
        "recent_incidents": [serialize_incident(i) for i in incidents[:6]],
        "recent_attacks": [serialize_attack_run(a) for a in attacks[:6]],
        "activity_feed": [serialize_audit(a) for a in audits],
        "reputation_trends": trend_points,
        "agent_snapshot": [serialize_agent(a) for a in sorted(agents, key=lambda x: -x.reputation_score)],
    }


# ---------------- Agents & Passport ---------------- #

@router.get("/agents")
def list_agents(
    search: str | None = None,
    capability: str | None = None,
    verification_status: str | None = None,
    availability_status: str | None = None,
    min_reputation: float | None = Query(default=None, ge=0, le=100),
    include_malicious: bool = True,
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    query = db.query(Agent)
    if not include_malicious:
        query = query.filter(Agent.is_malicious_sim.is_(False))
    if verification_status:
        query = query.filter(Agent.verification_status == verification_status)
    if availability_status:
        query = query.filter(Agent.availability_status == availability_status)
    if min_reputation is not None:
        query = query.filter(Agent.reputation_score >= min_reputation)

    agents = query.order_by(Agent.reputation_score.desc(), Agent.name.asc()).all()
    if search:
        q = search.strip().lower()
        agents = [
            a for a in agents
            if q in a.name.lower() or q in a.id.lower() or q in a.description.lower() or q in a.owner_name.lower()
        ]
    if capability:
        cap = capability.strip().lower()
        agents = [a for a in agents if any(cap in c.capability.lower() for c in a.capabilities)]
    return [serialize_agent(a) for a in agents]


@router.post("/agents", status_code=201)
def register_agent(payload: AgentCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent_id = _slugify(payload.id or payload.name)
    if db.get(Agent, agent_id):
        raise HTTPException(status_code=409, detail=f"Agent ID '{agent_id}' already exists.")
    if db.query(Agent).filter(Agent.name == payload.name).first():
        raise HTTPException(status_code=409, detail=f"Agent name '{payload.name}' already exists.")

    owner = db.get(User, payload.owner_id)
    if owner is None:
        owner = User(
            id=payload.owner_id,
            name=payload.owner_name,
            email=f"{_slugify(payload.owner_id)}@agentnexus.demo",
            role="owner",
            is_synthetic=True,
        )
        db.add(owner)
        db.flush()

    def _dedupe_normalized(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for raw in items:
            cleaned = raw.strip().lower()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
        return out

    norm_caps = _dedupe_normalized(payload.capabilities)
    norm_perms = _dedupe_normalized(payload.permissions)
    norm_task_types = _dedupe_normalized(payload.supported_task_types) or ["code_quality"]
    norm_restricted = _dedupe_normalized(payload.restricted_actions)

    public_pem, fingerprint = ensure_agent_keypair(agent_id)
    agent = Agent(
        id=agent_id,
        name=payload.name,
        role_title=payload.role_title,
        avatar=payload.avatar,
        accent_color=payload.accent_color,
        description=payload.description,
        owner_id=owner.id,
        owner_name=owner.name,
        public_key=public_pem,
        key_fingerprint=fingerprint,
        supported_task_types=norm_task_types,
        restricted_actions=norm_restricted,
        availability_status="available",
        verification_status="pending",
        reputation_score=50.0,
        trust_debt=0.0,
        restriction_level="none",
        is_seeded=False,
    )
    db.add(agent)
    db.flush()

    for cap_clean in norm_caps:
        db.add(AgentCapability(agent_id=agent.id, capability=cap_clean, proficiency=0.75, description="Declared capability"))
    for perm_clean in norm_perms:
        db.add(
            AgentPermission(
                agent_id=agent.id,
                permission=perm_clean,
                granted=True,
                is_sensitive=perm_clean in {"verify_contributions", "modify_permissions"},
                granted_by="operator-1",
            )
        )
    db.add(
        ReputationEvent(
            id=f"rep-{uuid.uuid4().hex[:10]}",
            agent_id=agent.id,
            event_type="seed",
            previous_score=50.0,
            new_score=50.0,
            delta=0.0,
            reason="Initial neutral reputation score (50.0) on registration.",
            breakdown={"score": 50.0},
            is_seeded=False,
        )
    )
    append_audit_log(
        db,
        actor_type="human",
        actor_id="operator-1",
        action="agent_registered",
        resource_type="agent",
        resource_id=agent.id,
        details={"name": agent.name, "owner_id": owner.id, "key_fingerprint": fingerprint},
    )
    db.commit()
    db.refresh(agent)
    return serialize_agent(agent, include_recent_activity=True, db=db)


@router.get("/agents/{agent_id}")
def get_agent(agent_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    return serialize_agent(agent, include_recent_activity=True, db=db)


@router.post("/agents/{agent_id}/verify")
def verify_agent_identity(
    agent_id: str,
    body: VerifySignatureRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        assert_system_active(db)
    except PermissionDeniedError as exc:
        raise HTTPException(status_code=423, detail=exc.message) from exc

    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")

    if body and body.signed_envelope:
        envelope = body.signed_envelope
    else:
        try:
            ensure_agent_keypair(agent.id)
            priv = load_private_key_pem(agent.id)
            challenge_payload = {
                "challenge": body.sample_message if body and body.sample_message else f"verify-identity:{agent.id}:{uuid.uuid4().hex[:8]}"
            }
            envelope = sign_envelope(priv, agent.id, challenge_payload)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = verify_signed_envelope(db, envelope, consume_nonce=True)
    if result.valid and result.attributed_agent_id == agent.id:
        agent.verification_status = "verified"
        agent.last_active_at = utcnow()
        append_audit_log(
            db,
            actor_type="agent",
            actor_id=agent.id,
            action="identity_verified",
            resource_type="agent",
            resource_id=agent.id,
            details={"key_fingerprint": agent.key_fingerprint, "nonce": envelope.get("nonce")},
        )
        db.commit()
        return {
            "agent_id": agent.id,
            "verified": True,
            "verification_status": agent.verification_status,
            "key_fingerprint": agent.key_fingerprint,
            "nonce": envelope.get("nonce"),
            "reason": result.reason,
        }

    append_audit_log(
        db,
        actor_type="attacker",
        actor_id=result.attributed_agent_id or "unknown",
        action="identity_verification_failed",
        resource_type="agent",
        resource_id=agent.id,
        details={"error_code": result.error_code, "reason": result.reason},
    )
    db.commit()
    raise HTTPException(status_code=403, detail=result.reason)


@router.post("/agents/{agent_id}/suspend")
async def suspend_agent(
    agent_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    agent.is_suspended = True
    agent.availability_status = "suspended"
    append_audit_log(db, actor_type="human", actor_id=operator, action="agent_suspended", resource_type="agent", resource_id=agent.id)
    db.commit()
    await ws_manager.broadcast("agent_control", {"agent_id": agent.id, "action": "suspended"})
    return serialize_agent(agent)


@router.post("/agents/{agent_id}/unsuspend")
async def unsuspend_agent(
    agent_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    agent.is_suspended = False
    agent.availability_status = "paused" if agent.is_paused else "available"
    append_audit_log(db, actor_type="human", actor_id=operator, action="agent_unsuspended", resource_type="agent", resource_id=agent.id)
    db.commit()
    await ws_manager.broadcast("agent_control", {"agent_id": agent.id, "action": "unsuspended"})
    return serialize_agent(agent)


@router.post("/agents/{agent_id}/pause")
async def pause_agent(
    agent_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    agent.is_paused = True
    if not agent.is_suspended:
        agent.availability_status = "paused"
    append_audit_log(db, actor_type="human", actor_id=operator, action="agent_paused", resource_type="agent", resource_id=agent.id)
    db.commit()
    await ws_manager.broadcast("agent_control", {"agent_id": agent.id, "action": "paused"})
    return serialize_agent(agent)


@router.post("/agents/{agent_id}/resume")
async def resume_agent(
    agent_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    agent.is_paused = False
    if not agent.is_suspended:
        agent.availability_status = "available"
    append_audit_log(db, actor_type="human", actor_id=operator, action="agent_resumed", resource_type="agent", resource_id=agent.id)
    db.commit()
    await ws_manager.broadcast("agent_control", {"agent_id": agent.id, "action": "resumed"})
    return serialize_agent(agent)


@router.post("/agents/{agent_id}/permissions")
def update_agent_permission(
    agent_id: str,
    body: PermissionToggleRequest,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")

    perm = (
        db.query(AgentPermission)
        .filter(AgentPermission.agent_id == agent.id, AgentPermission.permission == body.permission)
        .first()
    )
    if perm:
        perm.granted = body.granted
        perm.granted_by = operator
    else:
        db.add(
            AgentPermission(
                agent_id=agent.id,
                permission=body.permission,
                granted=body.granted,
                is_sensitive=body.is_sensitive,
                granted_by=operator,
            )
        )
    append_audit_log(
        db,
        actor_type="human",
        actor_id=operator,
        action="permission_updated",
        resource_type="agent",
        resource_id=agent.id,
        details={"permission": body.permission, "granted": body.granted},
    )
    db.commit()
    db.refresh(agent)
    return serialize_agent(agent)


@router.post("/agents/discover")
def discover_agents_endpoint(body: DiscoverRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    result = discover_agents(
        db,
        required_capabilities=body.required_capabilities,
        required_permission=body.required_permission,
        task_type=body.task_type,
        risk_level=body.risk_level,
        exclude_agent_ids=body.exclude_agent_ids,
        limit=body.limit,
    )
    return result


# ---------------- Challenges & Tasks ---------------- #

@router.get("/challenges")
def get_challenges() -> list[dict[str, Any]]:
    return list_challenges_public()


@router.post("/tasks", status_code=201)
async def create_task_endpoint(body: TaskCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        task = create_collaboration_task(
            db,
            challenge_id=body.challenge_id,
            title=body.title,
            description=body.description,
            created_by=body.created_by,
        )
        db.commit()
    except PermissionDeniedError as exc:
        raise HTTPException(status_code=423, detail=exc.message) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if body.auto_run:
        try:
            await run_collaboration_workflow(db, task)
        except WorkflowHaltedError as exc:
            db.refresh(task)
            detail = serialize_task_detail(db, task)
            detail["halted_reason"] = exc.reason
            return detail
        except RuntimeError as exc:
            task.status = "failed"
            task.current_stage = "error"
            db.commit()
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    db.refresh(task)
    return serialize_task_detail(db, task)


@router.get("/tasks")
def list_tasks(
    include_seeded: bool = True,
    include_attacks: bool = True,
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    query = db.query(Task)
    if not include_seeded:
        query = query.filter(Task.is_seeded.is_(False))
    if not include_attacks:
        query = query.filter(Task.is_attack_simulation.is_(False))
    tasks = query.order_by(Task.created_at.desc()).all()
    return [serialize_task_summary(t) for t in tasks]


@router.get("/tasks/{task_id}")
def get_task(task_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    return serialize_task_detail(db, task)


@router.post("/tasks/{task_id}/cancel")
async def cancel_task(
    task_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    if task.status in {"completed", "rejected", "cancelled"}:
        raise HTTPException(status_code=409, detail=f"Task '{task_id}' is already finalized ({task.status}).")
    task.cancel_requested = True
    task.status = "cancelled"
    task.current_stage = "cancelled_by_human"
    append_audit_log(db, actor_type="human", actor_id=operator, action="task_cancelled", resource_type="task", resource_id=task.id)
    db.commit()
    await ws_manager.broadcast("task_update", {"task_id": task.id, "status": "cancelled", "stage": "cancelled_by_human"})
    return serialize_task_summary(task)


@router.post("/tasks/{task_id}/pause")
async def pause_task(
    task_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    if task.status in {"completed", "rejected", "cancelled"}:
        raise HTTPException(status_code=409, detail=f"Task '{task_id}' cannot be paused in status '{task.status}'.")
    task.pause_requested = True
    task.status = "paused"
    append_audit_log(db, actor_type="human", actor_id=operator, action="task_paused", resource_type="task", resource_id=task.id)
    db.commit()
    await ws_manager.broadcast("task_update", {"task_id": task.id, "status": "paused", "stage": task.current_stage})
    return serialize_task_summary(task)


@router.post("/tasks/{task_id}/resume")
async def resume_task(
    task_id: str,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    if get_system_state(db).emergency_stopped:
        raise HTTPException(status_code=423, detail="Cannot resume task while global emergency stop is active.")
    if task.status != "paused":
        raise HTTPException(status_code=409, detail=f"Task '{task_id}' is not paused (status={task.status}).")
    task.pause_requested = False
    task.status = "running"
    append_audit_log(db, actor_type="human", actor_id=operator, action="task_resumed", resource_type="task", resource_id=task.id)
    db.commit()
    try:
        await run_collaboration_workflow(db, task)
    except WorkflowHaltedError:
        pass
    db.refresh(task)
    return serialize_task_detail(db, task)


@router.get("/tasks/{task_id}/integrity")
def check_task_integrity(task_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    return verify_task_contributions_integrity(db, task_id)


@router.get("/contributions/{contribution_id}/verify")
def check_single_contribution(contribution_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    contrib = db.get(Contribution, contribution_id)
    if not contrib:
        raise HTTPException(status_code=404, detail=f"Contribution '{contribution_id}' not found.")
    return verify_single_contribution(db, contrib)


@router.get("/tasks/{task_id}/contributions")
def get_task_contributions(task_id: str, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    rows = (
        db.query(Contribution)
        .filter(Contribution.task_id == task_id)
        .order_by(Contribution.created_at.asc())
        .all()
    )
    return [serialize_contribution(c) for c in rows]


@router.get("/tasks/{task_id}/evidence")
def get_task_evidence(task_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Return full Proof-of-Contribution Graph (PCG) nodes and edges for a task."""
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")

    contribs = (
        db.query(Contribution)
        .filter(Contribution.task_id == task_id)
        .order_by(Contribution.created_at.asc())
        .all()
    )
    verifications = db.query(VerificationResult).filter(VerificationResult.task_id == task_id).all()
    rep_events = db.query(ReputationEvent).filter(ReputationEvent.task_id == task_id).all()

    nodes: list[dict[str, Any]] = [
        {
            "id": f"node-task-{task.id}",
            "type": "task",
            "label": task.title,
            "subtitle": f"status: {task.status}",
            "status": task.status,
            "data": serialize_task_summary(task),
        }
    ]
    edges: list[dict[str, Any]] = []

    agent_ids_seen: set[str] = set()
    for c in contribs:
        if c.agent_id not in agent_ids_seen:
            agent_ids_seen.add(c.agent_id)
            ag = db.get(Agent, c.agent_id)
            nodes.append(
                {
                    "id": f"node-agent-{c.agent_id}",
                    "type": "agent",
                    "label": ag.name if ag else c.agent_id,
                    "subtitle": ag.role_title if ag else "Agent",
                    "status": ag.verification_status if ag else "unknown",
                    "data": serialize_agent(ag) if ag else {"id": c.agent_id},
                }
            )
            edges.append({"id": f"e-task-agent-{c.agent_id}", "source": f"node-task-{task.id}", "target": f"node-agent-{c.agent_id}", "label": "assigned"})

        nodes.append(
            {
                "id": f"node-ctr-{c.id}",
                "type": "contribution",
                "label": c.stage.replace("_", " ").title(),
                "subtitle": f"sha256:{c.artifact_hash[:10]}…",
                "status": c.verification_status,
                "data": serialize_contribution(c),
            }
        )
        if c.parent_contribution_id:
            edges.append(
                {
                    "id": f"e-ctr-{c.parent_contribution_id}-{c.id}",
                    "source": f"node-ctr-{c.parent_contribution_id}",
                    "target": f"node-ctr-{c.id}",
                    "label": "parent_hash",
                }
            )
        else:
            edges.append(
                {
                    "id": f"e-agent-ctr-{c.id}",
                    "source": f"node-agent-{c.agent_id}",
                    "target": f"node-ctr-{c.id}",
                    "label": "signed",
                }
            )

    for v in verifications:
        nodes.append(
            {
                "id": f"node-ver-{v.id}",
                "type": "verification",
                "label": f"Verdict: {v.verdict.upper()}",
                "subtitle": f"{v.tests_passed}/{v.tests_total} tests • {v.quality_score}/100",
                "status": v.verdict,
                "data": serialize_verification(v),
            }
        )
        edges.append(
            {
                "id": f"e-ctr-ver-{v.id}",
                "source": f"node-ctr-{v.contribution_id}",
                "target": f"node-ver-{v.id}",
                "label": "verified_by",
            }
        )

    for r in rep_events:
        nodes.append(
            {
                "id": f"node-rep-{r.id}",
                "type": "reputation",
                "label": f"{r.agent_id}: {r.delta:+.1f}",
                "subtitle": f"{r.previous_score:.1f} → {r.new_score:.1f}",
                "status": "approved" if r.delta >= 0 else "rejected",
                "data": serialize_reputation_event(r),
            }
        )
        if r.contribution_id:
            edges.append(
                {
                    "id": f"e-ctr-rep-{r.id}",
                    "source": f"node-ctr-{r.contribution_id}",
                    "target": f"node-rep-{r.id}",
                    "label": "reputation_impact",
                }
            )

    integrity = verify_task_contributions_integrity(db, task_id)
    return {
        "task_id": task.id,
        "task_status": task.status,
        "integrity": integrity,
        "nodes": nodes,
        "edges": edges,
        "contributions": [serialize_contribution(c) for c in contribs],
        "verifications": [serialize_verification(v) for v in verifications],
        "reputation_events": [serialize_reputation_event(r) for r in rep_events],
    }


# ---------------- Reviews, Reputation & Trust Debt ---------------- #

@router.post("/reviews")
def create_review(body: ReviewCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    outcome = submit_peer_review(
        db,
        task_id=body.task_id,
        reviewer_agent_id=body.reviewer_agent_id,
        target_agent_id=body.target_agent_id,
        rating=body.rating,
        comment=body.comment,
        signed_envelope=body.signed_envelope,
    )
    db.commit()
    if not outcome["accepted"]:
        status_code = 423 if outcome.get("error_code") == "emergency_stop_active" else 400
        raise HTTPException(status_code=status_code, detail=outcome)
    return outcome


@router.get("/reviews")
def list_reviews(status: str | None = None, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    query = db.query(Review)
    if status:
        query = query.filter(Review.status == status)
    return [serialize_review(r) for r in query.order_by(Review.created_at.desc()).limit(100).all()]


@router.get("/reputation/{agent_id}")
def get_agent_reputation(agent_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    breakdown = compute_reputation_breakdown(db, agent)
    history = (
        db.query(ReputationEvent)
        .filter(ReputationEvent.agent_id == agent.id)
        .order_by(ReputationEvent.created_at.desc())
        .all()
    )
    debt_history = (
        db.query(TrustDebtEvent)
        .filter(TrustDebtEvent.agent_id == agent.id)
        .order_by(TrustDebtEvent.created_at.desc())
        .all()
    )
    return {
        "agent": serialize_agent(agent),
        "reputation_score": round(agent.reputation_score, 2),
        "trust_debt": round(agent.trust_debt, 2),
        "restriction_level": agent.restriction_level,
        "recovery_progress_pct": round(max(0.0, 100.0 - agent.trust_debt), 1),
        "breakdown": breakdown,
        "history": [serialize_reputation_event(e) for e in history],
        "trust_debt_history": [serialize_trust_debt_event(d) for d in debt_history],
    }


@router.get("/trust/summary")
def get_trust_summary(db: Session = Depends(get_db)) -> dict[str, Any]:
    agents = db.query(Agent).order_by(Agent.reputation_score.desc()).all()
    events = db.query(ReputationEvent).order_by(ReputationEvent.created_at.desc()).limit(40).all()
    debt_events = db.query(TrustDebtEvent).order_by(TrustDebtEvent.created_at.desc()).limit(30).all()
    reviews = db.query(Review).order_by(Review.created_at.desc()).limit(40).all()
    suspicious_reviews = [serialize_review(r) for r in reviews if r.suspicious_flags]

    rankings = []
    for a in agents:
        rankings.append(
            {
                **serialize_agent(a),
                "breakdown": compute_reputation_breakdown(db, a),
                "recovery_progress_pct": round(max(0.0, 100.0 - a.trust_debt), 1),
            }
        )

    return {
        "weights": WEIGHTS,
        "rankings": rankings,
        "history": [serialize_reputation_event(e) for e in events],
        "trust_debt_events": [serialize_trust_debt_event(d) for d in debt_events],
        "reviews": [serialize_review(r) for r in reviews],
        "suspicious_activity": suspicious_reviews,
        "sybil_limitations": (
            "AgentNexus blocks self-reviews, duplicate reviews, unverified reviewers, non-participant reviews, "
            "and shared-owner Sybil rings, and flags reciprocal bursts. It does NOT claim 100% Sybil immunity "
            "against independently registered identities colluding slowly on real low-value tasks."
        ),
    }


# ---------------- Attack Simulation Lab ---------------- #

@router.post("/attacks/impersonation")
async def attack_impersonation(db: Session = Depends(get_db)) -> dict[str, Any]:
    return await run_impersonation_attack(db)


@router.post("/attacks/fake-reviews")
async def attack_fake_reviews(db: Session = Depends(get_db)) -> dict[str, Any]:
    return await run_fake_reviews_attack(db)


@router.post("/attacks/bad-work")
async def attack_bad_work(body: BadWorkAttackRequest | None = None, db: Session = Depends(get_db)) -> dict[str, Any]:
    challenge_id = body.challenge_id if body else "discount_calc"
    return await run_bad_work_attack(db, challenge_id=challenge_id)


@router.post("/attacks/run-all")
async def attack_run_all(db: Session = Depends(get_db)) -> dict[str, Any]:
    return await run_all_attacks(db)


@router.post("/attacks/reset")
def attack_reset(
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return reset_attack_environment(db, actor=operator)


@router.get("/attacks/history")
def attack_history(db: Session = Depends(get_db)) -> dict[str, Any]:
    runs = db.query(AttackRun).order_by(AttackRun.created_at.desc()).all()
    total = len(runs)
    defended = sum(1 for r in runs if r.defense_passed)
    return {
        "total_runs": total,
        "defended": defended,
        "breached": total - defended,
        "defense_rate_pct": round((defended / total) * 100.0, 1) if total else None,
        "runs": [serialize_attack_run(r) for r in runs],
    }


# ---------------- Human Control Center ---------------- #

@router.get("/system/state")
def get_system_state_endpoint(db: Session = Depends(get_db)) -> dict[str, Any]:
    state = get_system_state(db)
    return {
        "emergency_stopped": state.emergency_stopped,
        "stopped_reason": state.stopped_reason,
        "stopped_by": state.stopped_by,
        "stopped_at": state.stopped_at.isoformat() if state.stopped_at else None,
        "resumed_by": state.resumed_by,
        "resumed_at": state.resumed_at.isoformat() if state.resumed_at else None,
        "ai_mode": settings.effective_ai_mode,
        "note": "Cooperative cancellation halts workflows between steps; an already in-flight external LLM HTTP request may not terminate instantaneously.",
    }


@router.post("/system/emergency-stop")
async def emergency_stop(
    body: EmergencyStopRequest,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    state = get_system_state(db)
    state.emergency_stopped = True
    state.stopped_reason = body.reason
    state.stopped_by = operator
    state.stopped_at = utcnow()

    active_tasks = db.query(Task).filter(Task.status.in_(["pending", "running", "paused"])).all()
    for t in active_tasks:
        t.cancel_requested = True
        t.status = "cancelled"
        t.current_stage = "emergency_stopped"

    db.add(
        SecurityIncident(
            id=f"inc-{uuid.uuid4().hex[:10]}",
            incident_type="emergency_stop",
            severity="high",
            claimed_agent_id=None,
            attributed_agent_id=None,
            summary=f"Global emergency stop activated by {operator}: {body.reason}",
            defense_action=f"Halted new assignments, rejected agent actions, cancelled {len(active_tasks)} active task(s).",
            evidence={"cancelled_task_ids": [t.id for t in active_tasks]},
            is_simulated_attack=False,
        )
    )
    append_audit_log(
        db,
        actor_type="human",
        actor_id=operator,
        action="emergency_stop_activated",
        resource_type="system",
        resource_id="global",
        details={"reason": body.reason, "cancelled_tasks": len(active_tasks)},
    )
    db.commit()
    await ws_manager.broadcast("system_state", {"emergency_stopped": True, "reason": body.reason, "cancelled_tasks": len(active_tasks)})
    return {
        "emergency_stopped": True,
        "reason": body.reason,
        "cancelled_tasks": len(active_tasks),
        "message": "Global emergency stop active. Explicit human resume required.",
    }


@router.post("/system/resume")
async def resume_system(
    body: SystemResumeRequest,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    state = get_system_state(db)
    state.emergency_stopped = False
    state.resumed_by = operator
    state.resumed_at = utcnow()
    append_audit_log(
        db,
        actor_type="human",
        actor_id=operator,
        action="emergency_stop_released",
        resource_type="system",
        resource_id="global",
    )
    db.commit()
    await ws_manager.broadcast("system_state", {"emergency_stopped": False, "resumed_by": operator})
    return {"emergency_stopped": False, "resumed_by": operator, "message": "System resumed by human operator."}


@router.get("/approvals")
def list_approvals(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(ApprovalRequest).order_by(ApprovalRequest.created_at.desc()).all()
    return [serialize_approval(r) for r in rows]


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    operator: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.get(ApprovalRequest, approval_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Approval request '{approval_id}' not found.")
    row.status = body.decision
    row.decided_by = operator
    row.decision_note = body.note
    row.decided_at = utcnow()
    append_audit_log(
        db,
        actor_type="human",
        actor_id=operator,
        action=f"approval_{body.decision}",
        resource_type="approval",
        resource_id=row.id,
        details={"agent_id": row.agent_id, "action_name": row.action_name, "note": body.note},
    )
    db.commit()
    return serialize_approval(row)


@router.get("/incidents")
def list_incidents(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(100).all()
    return [serialize_incident(i) for i in rows]


# ---------------- Audit Log & Network Graph ---------------- #

@router.get("/audit")
def list_audit_logs(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(AuditLog).order_by(AuditLog.seq.desc()).limit(limit).all()
    return [serialize_audit(r) for r in rows]


@router.get("/audit/verify")
def verify_audit_integrity(db: Session = Depends(get_db)) -> dict[str, Any]:
    return verify_audit_chain(db)


@router.get("/network/graph")
def get_network_graph(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Return agent-to-agent collaboration and trust edges for React Flow."""
    agents = db.query(Agent).all()
    assignments = db.query(TaskAssignment).all()
    reviews = db.query(Review).filter(Review.status == "accepted").all()

    task_participants: dict[str, list[TaskAssignment]] = {}
    for a in assignments:
        task_participants.setdefault(a.task_id, []).append(a)

    collab_counts: dict[tuple[str, str], int] = {}
    for _tid, members in task_participants.items():
        ids = sorted({m.agent_id for m in members})
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                key = (ids[i], ids[j])
                collab_counts[key] = collab_counts.get(key, 0) + 1

    edges: list[dict[str, Any]] = []
    for (src, dst), count in collab_counts.items():
        edges.append(
            {
                "id": f"collab-{src}-{dst}",
                "source": src,
                "target": dst,
                "kind": "collaboration",
                "label": f"{count} task{'s' if count != 1 else ''}",
                "weight": count,
            }
        )
    for r in reviews:
        edges.append(
            {
                "id": f"trust-{r.id}",
                "source": r.reviewer_agent_id,
                "target": r.target_agent_id,
                "kind": "trust_review",
                "label": f"★ {r.rating:.1f}",
                "weight": r.rating,
            }
        )

    return {
        "nodes": [serialize_agent(a) for a in agents],
        "edges": edges,
    }
