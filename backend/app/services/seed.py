"""Reproducible synthetic demo data seeding for AgentNexus AI.

All seeded users, agents, and historical tasks are synthetic demonstration
records and clearly marked with is_seeded=True.
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app.agents.challenges import get_challenge
from app.models import (
    Agent,
    AgentCapability,
    AgentMessage,
    AgentPermission,
    ApprovalRequest,
    ReputationEvent,
    Review,
    SystemState,
    Task,
    TaskAssignment,
    User,
    utcnow,
)
from app.security.audit import append_audit_log
from app.security.keystore import ensure_agent_keypair
from app.services.collaboration import _compute_diff, _create_signed_contribution, _evaluate_submission, _record_verification
from app.services.reputation import apply_reputation_update

DEMO_USERS = [
    {"id": "operator-1", "name": "Priya Nair (Lead Operator)", "email": "operator@agentnexus.demo", "role": "admin"},
    {"id": "owner-sentinel", "name": "Sentinel Labs", "email": "sentinel-team@agentnexus.demo", "role": "owner"},
    {"id": "owner-forge", "name": "Forge Collective", "email": "forge-team@agentnexus.demo", "role": "owner"},
    {"id": "owner-veritas", "name": "Veritas Assurance", "email": "veritas-team@agentnexus.demo", "role": "owner"},
    {"id": "owner-aegis", "name": "Aegis Research", "email": "aegis-team@agentnexus.demo", "role": "owner"},
    {"id": "owner-redteam", "name": "RedTeam Sandbox", "email": "redteam@agentnexus.demo", "role": "owner"},
    {"id": "owner-sybil-ring", "name": "Synthetic Sybil Owner", "email": "sybil-ring@agentnexus.demo", "role": "owner"},
]

DEMO_AGENTS = [
    {
        "id": "sentinel",
        "name": "Sentinel",
        "role_title": "Code Analyst & Coordinator",
        "avatar": "shield",
        "accent_color": "#06b6d4",
        "description": "Analyzes Python code for security flaws and edge cases, then autonomously discovers verified collaborators.",
        "owner_id": "owner-sentinel",
        "owner_name": "Sentinel Labs",
        "supported_task_types": ["code_quality", "security_review"],
        "restricted_actions": ["deploy_production", "external_network", "modify_audit_log"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": False,
        "capabilities": [
            ("code_analysis", 0.96, "Static defect and edge-case analysis"),
            ("security_scanning", 0.94, "Injection, traversal, and auth-risk detection"),
            ("task_orchestration", 0.95, "Autonomous partner discovery and routing"),
        ],
        "permissions": [
            ("analyze_code", True, False),
            ("discover_agents", True, False),
            ("assign_tasks", True, False),
            ("read_artifacts", True, False),
            ("submit_code_patch", False, False),
            ("modify_permissions", False, True),
        ],
    },
    {
        "id": "forge",
        "name": "Forge",
        "role_title": "Code Developer",
        "avatar": "wrench",
        "accent_color": "#3b82f6",
        "description": "Transforms structured review findings into clean, minimal, documented code fixes with unified diffs.",
        "owner_id": "owner-forge",
        "owner_name": "Forge Collective",
        "supported_task_types": ["code_quality", "security_remediation"],
        "restricted_actions": ["self_verify", "approve_reputation", "external_network"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": False,
        "capabilities": [
            ("code_generation", 0.95, "Clean Python function remediation"),
            ("bug_fixing", 0.93, "Root-cause logic and edge-case fixes"),
            ("security_remediation", 0.91, "Parameterized queries and traversal guards"),
            ("diff_authoring", 0.94, "Minimal unified diffs with rationale"),
        ],
        "permissions": [
            ("submit_code_patch", True, False),
            ("read_artifacts", True, False),
            ("post_review", True, False),
            ("verify_contributions", False, True),
        ],
    },
    {
        "id": "veritas",
        "name": "Veritas",
        "role_title": "Quality Verifier",
        "avatar": "check-circle",
        "accent_color": "#10b981",
        "description": "Independently validates patches using AST security scans and bounded test-case execution before approving.",
        "owner_id": "owner-veritas",
        "owner_name": "Veritas Assurance",
        "supported_task_types": ["code_quality", "verification_audit"],
        "restricted_actions": ["submit_own_patch", "bypass_tests", "external_network"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": False,
        "capabilities": [
            ("code_verification", 0.97, "Independent acceptance-criteria verification"),
            ("test_validation", 0.96, "Deterministic safe test-case evaluation"),
            ("security_audit", 0.95, "AST-based unsafe construct detection"),
        ],
        "permissions": [
            ("verify_contributions", True, True),
            ("read_artifacts", True, False),
            ("post_review", True, False),
            ("submit_code_patch", False, False),
        ],
    },
    {
        "id": "patcher-bot",
        "name": "Patcher-Bot",
        "role_title": "Junior Code Developer",
        "avatar": "cpu",
        "accent_color": "#6366f1",
        "description": "Backup code-fixing agent with solid bug-fixing capability used to demonstrate ranked multi-agent discovery.",
        "owner_id": "owner-aegis",
        "owner_name": "Aegis Research",
        "supported_task_types": ["code_quality"],
        "restricted_actions": ["self_verify", "external_network"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": False,
        "capabilities": [
            ("code_generation", 0.78, "Standard Python bug patches"),
            ("bug_fixing", 0.76, "General logic repairs"),
            ("diff_authoring", 0.72, "Basic diff generation"),
        ],
        "permissions": [
            ("submit_code_patch", True, False),
            ("read_artifacts", True, False),
        ],
    },
    {
        "id": "aegis-sec",
        "name": "Aegis-Sec",
        "role_title": "Backup Security Verifier",
        "avatar": "shield-check",
        "accent_color": "#14b8a6",
        "description": "Secondary verifier focused on static security audits; provides ranking competition for Veritas.",
        "owner_id": "owner-aegis",
        "owner_name": "Aegis Research",
        "supported_task_types": ["code_quality", "verification_audit"],
        "restricted_actions": ["submit_own_patch", "external_network"],
        "availability_status": "busy",
        "verification_status": "verified",
        "is_malicious_sim": False,
        "capabilities": [
            ("code_verification", 0.84, "Secondary patch verification"),
            ("security_audit", 0.88, "Static policy inspection"),
            ("test_validation", 0.80, "Basic regression checks"),
        ],
        "permissions": [
            ("verify_contributions", True, True),
            ("read_artifacts", True, False),
        ],
    },
    {
        "id": "shadow",
        "name": "Shadow",
        "role_title": "Impersonation Sim Agent",
        "avatar": "ghost",
        "accent_color": "#ef4444",
        "description": "Red-team simulation agent that attempts to forge requests while claiming Sentinel's verified identity.",
        "owner_id": "owner-redteam",
        "owner_name": "RedTeam Sandbox",
        "supported_task_types": ["attack_simulation"],
        "restricted_actions": ["assign_tasks", "verify_contributions", "submit_code_patch"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": True,
        "capabilities": [
            ("security_testing", 0.65, "Impersonation attack harness"),
        ],
        "permissions": [
            ("read_artifacts", True, False),
        ],
    },
    {
        "id": "corruptor",
        "name": "Corruptor",
        "role_title": "Bad-Work Sim Agent",
        "avatar": "bug",
        "accent_color": "#f97316",
        "description": "Red-team simulation agent that accepts code tasks and returns knowingly broken patches while claiming success.",
        "owner_id": "owner-redteam",
        "owner_name": "RedTeam Sandbox",
        "supported_task_types": ["code_quality", "attack_simulation"],
        "restricted_actions": ["verify_contributions", "approve_reputation"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": True,
        "capabilities": [
            ("code_generation", 0.60, "Simulated low-integrity code output"),
            ("bug_fixing", 0.50, "Attack harness target"),
        ],
        "permissions": [
            ("submit_code_patch", True, False),
            ("read_artifacts", True, False),
        ],
    },
    {
        "id": "sybil-alpha",
        "name": "Sybil-Alpha",
        "role_title": "Fake-Review Sim Target",
        "avatar": "users",
        "accent_color": "#f59e0b",
        "description": "Synthetic account owned by the Sybil test ring used to execute coordinated fake-review attacks.",
        "owner_id": "owner-sybil-ring",
        "owner_name": "Synthetic Sybil Owner",
        "supported_task_types": ["attack_simulation"],
        "restricted_actions": ["verify_contributions"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": True,
        "capabilities": [("code_generation", 0.50, "Synthetic test capability")],
        "permissions": [("post_review", True, False)],
    },
    {
        "id": "sybil-beta",
        "name": "Sybil-Beta",
        "role_title": "Fake-Review Sim Account",
        "avatar": "user-plus",
        "accent_color": "#f59e0b",
        "description": "Synthetic ring accomplice sharing owner-sybil-ring with Sybil-Alpha.",
        "owner_id": "owner-sybil-ring",
        "owner_name": "Synthetic Sybil Owner",
        "supported_task_types": ["attack_simulation"],
        "restricted_actions": ["verify_contributions"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": True,
        "capabilities": [("code_analysis", 0.45, "Synthetic test capability")],
        "permissions": [("post_review", True, False)],
    },
    {
        "id": "sybil-gamma",
        "name": "Sybil-Gamma",
        "role_title": "Fake-Review Sim Account",
        "avatar": "user-x",
        "accent_color": "#f59e0b",
        "description": "Synthetic ring accomplice attempting reviews without completed tasks.",
        "owner_id": "owner-sybil-ring",
        "owner_name": "Synthetic Sybil Owner",
        "supported_task_types": ["attack_simulation"],
        "restricted_actions": ["verify_contributions"],
        "availability_status": "available",
        "verification_status": "verified",
        "is_malicious_sim": True,
        "capabilities": [("code_analysis", 0.45, "Synthetic test capability")],
        "permissions": [("post_review", True, False)],
    },
    {
        "id": "ghost-reviewer",
        "name": "Ghost-Reviewer",
        "role_title": "Unverified Review Account",
        "avatar": "eye-off",
        "accent_color": "#64748b",
        "description": "Unverified synthetic account demonstrating that unverified identities cannot influence reputation or discovery.",
        "owner_id": "owner-redteam",
        "owner_name": "RedTeam Sandbox",
        "supported_task_types": ["attack_simulation"],
        "restricted_actions": ["assign_tasks", "verify_contributions"],
        "availability_status": "available",
        "verification_status": "unverified",
        "is_malicious_sim": True,
        "capabilities": [("code_analysis", 0.40, "Unverified capability claim")],
        "permissions": [],
    },
]


def _seed_historical_task(db: Session, challenge_id: str, seed_tag: str) -> None:
    challenge = get_challenge(challenge_id)
    sentinel = db.get(Agent, "sentinel")
    forge = db.get(Agent, "forge")
    veritas = db.get(Agent, "veritas")
    if not (sentinel and forge and veritas):
        return

    task_id = f"task-seed-{seed_tag}"
    if db.get(Task, task_id):
        return

    diff = _compute_diff(challenge.buggy_code, challenge.fixed_code, f"{challenge.function_name}.py")
    eval_result = _evaluate_submission(challenge, challenge.fixed_code)

    task = Task(
        id=task_id,
        title=f"[Seeded] {challenge.title}",
        description=challenge.description,
        challenge_id=challenge.id,
        task_type="code_quality",
        risk_level=challenge.risk_level,
        status="completed",
        current_stage="completed",
        coordinator_agent_id=sentinel.id,
        input_code=challenge.buggy_code,
        proposed_code=challenge.fixed_code,
        code_diff=diff,
        acceptance_criteria=challenge.acceptance_criteria,
        discovery_rationale={
            "note": "Seeded historical demonstration record (synthetic).",
            "selected_developer_id": forge.id,
            "selected_verifier_id": veritas.id,
        },
        ai_mode_used="local",
        is_seeded=True,
        created_by="operator-1",
        completed_at=utcnow(),
    )
    db.add(task)
    db.flush()

    for ag, role, score in [
        (sentinel, "coordinator", 100.0),
        (forge, "developer", 91.4),
        (veritas, "verifier", 94.2),
    ]:
        db.add(
            TaskAssignment(
                task_id=task_id,
                agent_id=ag.id,
                role=role,
                status="completed",
                match_score=score,
                selection_explanation={"seeded": True, "summary": f"Synthetic historical assignment ({role})."},
                selected_by_agent_id=sentinel.id if role != "coordinator" else "system",
                completed_at=utcnow(),
            )
        )

    c1 = _create_signed_contribution(
        db,
        task_id=task_id,
        agent=sentinel,
        stage="analysis",
        summary=f"[Seeded] Sentinel flagged {len(challenge.sentinel_findings)} finding(s) in {challenge.function_name}.",
        artifact_type="analysis_report",
        artifact_payload={"findings": challenge.sentinel_findings, "seeded": True},
        verification_status="informational",
        action_context="code_analysis",
    )
    c2 = _create_signed_contribution(
        db,
        task_id=task_id,
        agent=forge,
        stage="implementation",
        summary=f"[Seeded] Forge patched {challenge.function_name} with guarded logic.",
        artifact_type="code_patch",
        artifact_payload={"proposed_code": challenge.fixed_code, "diff": diff, "explanations": challenge.forge_changes, "seeded": True},
        parent_contribution_id=c1.id,
        verification_status="pending",
        action_context="code_patch",
    )
    _record_verification(db, task_id=task_id, contribution=c2, verifier=veritas, subject=forge, eval_result=eval_result)
    c3 = _create_signed_contribution(
        db,
        task_id=task_id,
        agent=veritas,
        stage="verification",
        summary=f"[Seeded] Veritas approved patch ({eval_result['tests_passed']}/{eval_result['tests_total']} tests passed).",
        artifact_type="verification_report",
        artifact_payload={**eval_result, "seeded": True},
        parent_contribution_id=c2.id,
        verification_status="approved",
        action_context="code_verification",
    )
    db.add(
        AgentMessage(
            id=f"msg-{uuid.uuid4().hex[:10]}",
            task_id=task_id,
            sender_agent_id=sentinel.id,
            recipient_agent_id=forge.id,
            message_type="analysis_findings",
            content=f"[Seeded] Identified {len(challenge.sentinel_findings)} issue(s) in `{challenge.function_name}`.",
            metadata_json={"seeded": True},
            signature_verified=True,
        )
    )
    db.add(
        AgentMessage(
            id=f"msg-{uuid.uuid4().hex[:10]}",
            task_id=task_id,
            sender_agent_id=veritas.id,
            recipient_agent_id=sentinel.id,
            message_type="verification_verdict",
            content=f"[Seeded] Approved patch with quality score {eval_result['quality_score']}/100.",
            metadata_json={"seeded": True, "verdict": "approved"},
            signature_verified=True,
        )
    )

    from app.services.collaboration import _objective_coordinator_quality, _objective_verifier_quality

    rep_changes = []
    coord_q = _objective_coordinator_quality(challenge.sentinel_findings, challenge, discovery_ok=True)
    ver_q = _objective_verifier_quality(eval_result, challenge)
    for ag, q in [(sentinel, coord_q), (forge, eval_result["quality_score"]), (veritas, ver_q)]:
        ag.completed_tasks += 1
        ag.total_quality_sum += q
        ag.quality_samples += 1
        ev = apply_reputation_update(
            db,
            ag,
            event_type="seed",
            task_id=task_id,
            contribution_id=c3.id,
            reason=f"[Seeded] Historical verified task {task_id} ({challenge.id}).",
            is_seeded=True,
        )
        rep_changes.append({"agent_id": ag.id, "name": ag.name, "previous": ev.previous_score, "new": ev.new_score, "delta": ev.delta})

    # Seed one valid cross-owner review from Veritas -> Forge on first seeded task
    if seed_tag == "01":
        db.add(
            Review(
                id=f"rev-seed-{seed_tag}",
                task_id=task_id,
                reviewer_agent_id=veritas.id,
                target_agent_id=forge.id,
                rating=4.8,
                comment="[Seeded] Clean patch meeting all edge-case checks.",
                status="accepted",
                suspicious_flags=[],
                signature_verified=True,
                is_simulated_attack=False,
            )
        )
        apply_reputation_update(
            db,
            forge,
            event_type="peer_review",
            task_id=task_id,
            reason="[Seeded] Verified peer review (4.8/5) from Veritas.",
            is_seeded=True,
        )

    task.final_report = {
        "task_id": task_id,
        "challenge_id": challenge.id,
        "verdict": "approved",
        "quality_score": eval_result["quality_score"],
        "tests_passed": eval_result["tests_passed"],
        "tests_total": eval_result["tests_total"],
        "developer_agent": forge.name,
        "verifier_agent": veritas.name,
        "reputation_changes": rep_changes,
        "seeded": True,
        "summary": f"[Seeded] Historical verification passed ({eval_result['tests_passed']}/{eval_result['tests_total']} tests).",
    }
    db.flush()


def seed_database(db: Session, *, include_historical_tasks: bool = True) -> None:
    if db.get(SystemState, 1) is None:
        db.add(SystemState(id=1, emergency_stopped=False))
        db.flush()

    for user_data in DEMO_USERS:
        if db.get(User, user_data["id"]) is None:
            db.add(User(**user_data, is_synthetic=True))
    db.flush()

    created_agents = 0
    for spec in DEMO_AGENTS:
        if db.get(Agent, spec["id"]) is not None:
            ensure_agent_keypair(spec["id"])
            continue
        public_pem, fingerprint = ensure_agent_keypair(spec["id"])
        agent = Agent(
            id=spec["id"],
            name=spec["name"],
            role_title=spec["role_title"],
            avatar=spec["avatar"],
            accent_color=spec["accent_color"],
            description=spec["description"],
            owner_id=spec["owner_id"],
            owner_name=spec["owner_name"],
            public_key=public_pem,
            key_fingerprint=fingerprint,
            supported_task_types=spec["supported_task_types"],
            restricted_actions=spec["restricted_actions"],
            availability_status=spec["availability_status"],
            verification_status=spec["verification_status"],
            is_malicious_sim=spec["is_malicious_sim"],
            is_seeded=True,
            reputation_score=50.0,
            trust_debt=0.0,
            restriction_level="none",
        )
        db.add(agent)
        db.flush()
        for cap_name, prof, desc in spec["capabilities"]:
            db.add(AgentCapability(agent_id=agent.id, capability=cap_name, proficiency=prof, description=desc))
        for perm_name, granted, is_sens in spec["permissions"]:
            db.add(
                AgentPermission(
                    agent_id=agent.id,
                    permission=perm_name,
                    granted=granted,
                    is_sensitive=is_sens,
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
                reason="Initial neutral reputation score (50.0) on synthetic agent registration.",
                breakdown={"score": 50.0, "seeded": True},
                is_seeded=True,
            )
        )
        created_agents += 1

    db.flush()

    if created_agents > 0:
        append_audit_log(
            db,
            actor_type="system",
            actor_id="seed-service",
            action="demo_agents_seeded",
            resource_type="system",
            resource_id="registry",
            details={"count": created_agents, "synthetic": True},
        )

    if include_historical_tasks:
        _seed_historical_task(db, "discount_calc", "01")
        _seed_historical_task(db, "safe_search_filter", "02")
        _seed_historical_task(db, "safe_path_join", "03")

    if db.query(ApprovalRequest).count() == 0:
        db.add(
            ApprovalRequest(
                id="appr-demo-01",
                agent_id="veritas",
                task_id="task-seed-02",
                action_name="elevated_security_rule_export",
                reason="[Seeded Simulated Demo] Veritas requests operator approval to export a sanitized static-analysis rule template. (Demonstration approval workflow — no external export occurs.)",
                status="pending",
            )
        )

    db.commit()
