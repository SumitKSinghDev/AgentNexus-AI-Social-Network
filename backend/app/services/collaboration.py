"""Three-Agent Real Collaboration Orchestrator (Sentinel -> Forge -> Veritas).

Repairs & guarantees:
  - Full Ed25519 signed envelope persistence binding task_id, contribution_id,
    parent_contribution_id, stage, agent_id, action, artifact_type, and payload.
  - Rechecks emergency stop, task cancellation/pause, AND agent permissions
    before AND after async AI calls and before committing state/reputation.
  - Idempotent pause/resume: resumes cleanly from the next incomplete stage
    without duplicating contributions or reputation awards.
  - Deterministic terminal state when both initial and replacement attempts fail.
  - Actual secondary independent verification for agents with elevated Trust Debt.
  - Objective output-quality metrics (no hardcoded 92.0 / 95.0 rewards).
  - Clear AI provenance distinguishing gemini_generated vs deterministic_fallback
    vs local_deterministic.
"""

from __future__ import annotations

import difflib
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.agents.challenges import CodeChallenge, get_challenge
from app.agents.llm_client import generate_gemini_json
from app.config import settings
from app.models import (
    Agent,
    AgentMessage,
    Contribution,
    SecurityIncident,
    Task,
    TaskAssignment,
    VerificationResult,
    utcnow,
)
from app.security.audit import append_audit_log
from app.security.crypto import hash_artifact, sign_envelope, verify_signed_envelope
from app.security.integrity import build_contribution_signed_payload
from app.security.keystore import ensure_agent_keypair, load_private_key_pem
from app.security.permissions import PermissionDeniedError, assert_agent_can_act, assert_system_active
from app.security.safe_eval import run_safe_test_cases, static_security_scan
from app.services.discovery import discover_agents
from app.services.reputation import record_failed_or_bad_work, record_verified_success
from app.services.ws_manager import ws_manager


class WorkflowHaltedError(Exception):
    def __init__(self, reason: str, status: str = "cancelled") -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


def _create_signed_contribution(
    db: Session,
    *,
    task_id: str,
    agent: Agent,
    stage: str,
    summary: str,
    artifact_type: str,
    artifact_payload: dict[str, Any],
    parent_contribution_id: str | None = None,
    verification_status: str = "informational",
    action_context: str = "contribution",
) -> Contribution:
    contribution_id = f"ctr-{uuid.uuid4().hex[:10]}"
    public_pem, key_fp = ensure_agent_keypair(agent.id)
    _ = public_pem
    private_pem = load_private_key_pem(agent.id)

    bound_payload = build_contribution_signed_payload(
        contribution_id=contribution_id,
        task_id=task_id,
        agent_id=agent.id,
        stage=stage,
        artifact_type=artifact_type,
        artifact_payload=artifact_payload,
        parent_contribution_id=parent_contribution_id,
        action_context=action_context,
    )
    envelope = sign_envelope(private_pem, agent.id, bound_payload)
    verification = verify_signed_envelope(db, envelope, consume_nonce=True)
    if not verification.valid:
        raise PermissionDeniedError(
            f"Contribution signature verification failed: {verification.reason}",
            code="invalid_signature",
        )

    contrib = Contribution(
        id=contribution_id,
        task_id=task_id,
        agent_id=agent.id,
        stage=stage,
        summary=summary,
        artifact_type=artifact_type,
        artifact_payload=artifact_payload,
        artifact_hash=hash_artifact(artifact_payload),
        signature=envelope["signature"],
        signed_envelope=envelope,
        signature_timestamp=envelope["timestamp"],
        action_context=action_context,
        signing_key_fingerprint=key_fp,
        signature_verified=True,
        nonce=envelope["nonce"],
        parent_contribution_id=parent_contribution_id,
        verification_status=verification_status,
    )
    db.add(contrib)
    db.flush()

    append_audit_log(
        db,
        actor_type="agent",
        actor_id=agent.id,
        action=f"contribution_{stage}",
        resource_type="contribution",
        resource_id=contrib.id,
        details={
            "task_id": task_id,
            "artifact_hash": contrib.artifact_hash,
            "parent_contribution_id": parent_contribution_id,
            "signing_key_fingerprint": key_fp,
            "signature_verified": True,
        },
    )
    return contrib


def _add_message(
    db: Session,
    *,
    task_id: str,
    sender_id: str,
    recipient_id: str,
    message_type: str,
    content: str,
    metadata: dict[str, Any] | None = None,
) -> AgentMessage:
    msg = AgentMessage(
        id=f"msg-{uuid.uuid4().hex[:10]}",
        task_id=task_id,
        sender_agent_id=sender_id,
        recipient_agent_id=recipient_id,
        message_type=message_type,
        content=content,
        metadata_json=metadata or {},
        signature_verified=True,
    )
    db.add(msg)
    db.flush()
    return msg


def _check_control_gate(
    db: Session,
    task: Task,
    *,
    agent: Agent | None = None,
    required_permission: str | None = None,
    current_stage: str | None = None,
) -> None:
    """Recheck global emergency stop, task cancel/pause, and optional agent permission."""
    db.expire_all()
    refreshed_task = db.get(Task, task.id)
    try:
        assert_system_active(db)
    except PermissionDeniedError as exc:
        if refreshed_task:
            refreshed_task.status = "cancelled"
            refreshed_task.current_stage = "emergency_stopped"
            db.flush()
        raise WorkflowHaltedError(exc.message, status="cancelled") from exc

    if refreshed_task and refreshed_task.cancel_requested:
        refreshed_task.status = "cancelled"
        refreshed_task.current_stage = "cancelled_by_human"
        db.flush()
        raise WorkflowHaltedError("Task cancelled by human operator.", status="cancelled")

    if refreshed_task and refreshed_task.pause_requested:
        refreshed_task.status = "paused"
        if current_stage:
            refreshed_task.paused_after_stage = current_stage
        db.flush()
        raise WorkflowHaltedError("Task paused by human operator.", status="paused")

    if agent is not None:
        fresh_agent = db.get(Agent, agent.id)
        if fresh_agent is None:
            raise WorkflowHaltedError(f"Agent '{agent.id}' no longer exists.", status="failed")
        try:
            assert_agent_can_act(db, fresh_agent, required_permission=required_permission)
        except PermissionDeniedError as exc:
            if refreshed_task:
                refreshed_task.status = "cancelled" if exc.code == "emergency_stop_active" else "failed"
                refreshed_task.current_stage = exc.code
                db.flush()
            raise WorkflowHaltedError(exc.message, status=refreshed_task.status if refreshed_task else "failed") from exc


def _compute_diff(original: str, proposed: str, filename: str = "solution.py") -> str:
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            proposed.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )


def _evaluate_submission(challenge: CodeChallenge, proposed_code: str) -> dict[str, Any]:
    security_checks = static_security_scan(proposed_code)
    security_passed = all(c["passed"] for c in security_checks)
    syntax_ok = any(c["check"] == "syntax_valid" and c["passed"] for c in security_checks)

    test_results = (
        run_safe_test_cases(proposed_code, challenge.function_name, challenge.test_cases)
        if syntax_ok
        else [
            {
                "name": tc["name"],
                "passed": False,
                "expected": repr(tc.get("expected", tc.get("expect_error"))),
                "actual": "skipped due to syntax error",
                "detail": "Skipped because code failed AST syntax parsing.",
            }
            for tc in challenge.test_cases
        ]
    )

    tests_total = len(test_results)
    tests_passed = sum(1 for t in test_results if t["passed"])
    tests_failed = tests_total - tests_passed

    all_passed = security_passed and tests_failed == 0 and tests_total > 0
    test_ratio = (tests_passed / tests_total) if tests_total else 0.0
    sec_ratio = (sum(1 for c in security_checks if c["passed"]) / len(security_checks)) if security_checks else 0.0
    quality_score = round(max(0.0, min(100.0, (0.70 * test_ratio + 0.30 * sec_ratio) * 100.0)), 2)

    findings: list[str] = []
    for c in security_checks:
        if not c["passed"]:
            findings.append(f"SECURITY FAIL [{c['check']}]: {c['detail']}")
    for t in test_results:
        if not t["passed"]:
            findings.append(f"TEST FAIL [{t['name']}]: {t['detail']}")
    if not findings:
        findings.append("All static AST security checks and deterministic test cases passed.")

    criteria_results = []
    for idx, crit in enumerate(challenge.acceptance_criteria):
        passed = all_passed or (idx < len(test_results) and test_results[idx]["passed"] and security_passed)
        criteria_results.append({"criterion": crit, "passed": passed})

    return {
        "verdict": "approved" if all_passed else "rejected",
        "quality_score": quality_score,
        "tests_total": tests_total,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "test_details": test_results,
        "security_checks": security_checks,
        "findings": findings,
        "criteria_results": criteria_results,
        "execution_mode": "safe_ast_evaluator",
    }


def _objective_coordinator_quality(findings: list[dict[str, str]], challenge: CodeChallenge, discovery_ok: bool) -> float:
    expected_count = max(1, len(challenge.sentinel_findings))
    coverage = min(1.0, len(findings) / expected_count)
    discovery_component = 1.0 if discovery_ok else 0.0
    return round((0.65 * coverage + 0.35 * discovery_component) * 100.0, 2)


def _objective_verifier_quality(eval_result: dict[str, Any], challenge: CodeChallenge) -> float:
    expected_tests = max(1, len(challenge.test_cases))
    test_coverage = min(1.0, eval_result["tests_total"] / expected_tests)
    sec_checks = eval_result.get("security_checks") or []
    sec_coverage = min(1.0, len(sec_checks) / 6.0)
    return round((0.65 * test_coverage + 0.35 * sec_coverage) * 100.0, 2)


def _record_verification(
    db: Session,
    *,
    task_id: str,
    contribution: Contribution,
    verifier: Agent,
    subject: Agent,
    eval_result: dict[str, Any],
    verification_tier: str = "primary",
) -> VerificationResult:
    ver = VerificationResult(
        id=f"ver-{uuid.uuid4().hex[:10]}",
        task_id=task_id,
        contribution_id=contribution.id,
        verifier_agent_id=verifier.id,
        subject_agent_id=subject.id,
        verdict=eval_result["verdict"],
        quality_score=eval_result["quality_score"],
        tests_total=eval_result["tests_total"],
        tests_passed=eval_result["tests_passed"],
        tests_failed=eval_result["tests_failed"],
        test_details=eval_result["test_details"],
        security_checks=eval_result["security_checks"],
        findings=eval_result["findings"],
        criteria_results=eval_result["criteria_results"],
        execution_mode=eval_result["execution_mode"],
        verification_tier=verification_tier,
    )
    if verification_tier == "primary":
        contribution.verification_status = eval_result["verdict"]
    db.add(ver)
    db.flush()
    return ver


def create_collaboration_task(
    db: Session,
    *,
    challenge_id: str,
    title: str | None = None,
    description: str | None = None,
    created_by: str = "operator-1",
    is_attack_simulation: bool = False,
) -> Task:
    assert_system_active(db)
    challenge = get_challenge(challenge_id)
    task = Task(
        id=f"task-{uuid.uuid4().hex[:8]}",
        title=title or challenge.title,
        description=description or challenge.description,
        challenge_id=challenge.id,
        task_type="code_quality",
        risk_level=challenge.risk_level,
        status="pending",
        current_stage="queued",
        input_code=challenge.buggy_code,
        acceptance_criteria=challenge.acceptance_criteria,
        ai_mode_used=settings.effective_ai_mode,
        ai_provenance={
            "configured_mode": settings.effective_ai_mode,
            "analysis_source": "pending",
            "implementation_source": "pending",
            "fallback_used": False,
        },
        is_seeded=False,
        is_attack_simulation=is_attack_simulation,
        created_by=created_by,
    )
    db.add(task)
    db.flush()
    append_audit_log(
        db,
        actor_type="human",
        actor_id=created_by,
        action="task_created",
        resource_type="task",
        resource_id=task.id,
        details={"challenge_id": challenge.id, "risk_level": challenge.risk_level, "ai_mode": task.ai_mode_used},
    )
    return task


async def run_collaboration_workflow(
    db: Session,
    task: Task,
    *,
    force_developer_id: str | None = None,
    inject_bad_work: bool = False,
    allow_auto_recovery: bool = True,
    inject_replacement_bad_work: bool = False,
) -> dict[str, Any]:
    """Execute or resume the Sentinel -> Discovery -> Forge -> Veritas workflow idempotently."""
    if task.status in {"completed", "rejected", "cancelled"} and task.final_report:
        return task.final_report

    challenge = get_challenge(task.challenge_id)
    sentinel = db.get(Agent, "sentinel")
    if not sentinel:
        raise RuntimeError("Coordinator agent 'sentinel' is not registered.")

    try:
        assert_agent_can_act(db, sentinel, required_permission="analyze_code")
    except PermissionDeniedError as exc:
        task.status = "cancelled" if exc.code == "emergency_stop_active" else "failed"
        task.current_stage = exc.code
        db.commit()
        raise WorkflowHaltedError(exc.message, status=task.status) from exc

    if task.pause_requested:
        task.status = "paused"
        db.commit()
        raise WorkflowHaltedError("Task paused by human operator.", status="paused")

    task.status = "running"
    task.coordinator_agent_id = sentinel.id
    is_sim = bool(task.is_attack_simulation)

    existing_coord = (
        db.query(TaskAssignment)
        .filter(
            TaskAssignment.task_id == task.id,
            TaskAssignment.agent_id == sentinel.id,
            TaskAssignment.role == "coordinator",
        )
        .first()
    )
    if existing_coord is None:
        db.add(
            TaskAssignment(
                task_id=task.id,
                agent_id=sentinel.id,
                role="coordinator",
                status="active",
                match_score=100.0,
                selection_explanation={"summary": "Default trusted coordinator for code-quality workflows."},
                selected_by_agent_id="system",
            )
        )
    db.commit()

    def _stage_contrib(stage: str) -> Contribution | None:
        return (
            db.query(Contribution)
            .filter(Contribution.task_id == task.id, Contribution.stage == stage)
            .order_by(Contribution.created_at.desc())
            .first()
        )

    provenance = dict(task.ai_provenance or {"configured_mode": settings.effective_ai_mode, "fallback_used": False})

    try:
        # ---- Stage 1: Sentinel analyzes code (idempotent) ----
        analysis_contrib = _stage_contrib("analysis")
        if analysis_contrib is None:
            _check_control_gate(db, task, agent=sentinel, required_permission="analyze_code", current_stage="queued")
            task.current_stage = "analysis"
            db.commit()
            await ws_manager.broadcast("task_update", {"task_id": task.id, "stage": "analysis", "status": "running", "agent": sentinel.name})

            findings = list(challenge.sentinel_findings)
            analysis_source = "local_deterministic"

            if settings.effective_ai_mode == "gemini":
                gemini_analysis = await generate_gemini_json(
                    f"You are Sentinel, a Python security analyst. Analyze this code for bugs and security risks.\n"
                    f"Respond strictly as JSON with key 'findings' as a list of objects with keys severity, type, issue.\n"
                    f"Code:\n{task.input_code}"
                )
                # CRITICAL: Recheck emergency stop, cancel, pause, and permissions AFTER async AI call!
                _check_control_gate(db, task, agent=sentinel, required_permission="analyze_code", current_stage="analysis")
                if gemini_analysis and isinstance(gemini_analysis.get("findings"), list) and gemini_analysis["findings"]:
                    parsed = [
                        {
                            "severity": str(f.get("severity", "medium")),
                            "type": str(f.get("type", "Quality")),
                            "issue": str(f.get("issue", "")),
                        }
                        for f in gemini_analysis["findings"][:5]
                        if f.get("issue")
                    ]
                    if parsed:
                        findings = parsed
                        analysis_source = "gemini_generated"
                    else:
                        analysis_source = "deterministic_fallback"
                        provenance["fallback_used"] = True
                else:
                    analysis_source = "deterministic_fallback"
                    provenance["fallback_used"] = True
            else:
                _check_control_gate(db, task, agent=sentinel, required_permission="analyze_code", current_stage="analysis")

            provenance["analysis_source"] = analysis_source
            task.ai_provenance = provenance
            task.ai_mode_used = "gemini" if analysis_source == "gemini_generated" else "local"

            analysis_payload = {
                "challenge_id": challenge.id,
                "function_name": challenge.function_name,
                "findings": findings,
                "required_developer_capabilities": challenge.required_dev_capabilities,
                "required_verifier_capabilities": challenge.required_verifier_capabilities,
                "ai_source": analysis_source,
            }
            analysis_contrib = _create_signed_contribution(
                db,
                task_id=task.id,
                agent=sentinel,
                stage="analysis",
                summary=f"Sentinel identified {len(findings)} bug/security finding(s) in {challenge.function_name} [{analysis_source}].",
                artifact_type="analysis_report",
                artifact_payload=analysis_payload,
                verification_status="informational",
                action_context="code_analysis",
            )
            _add_message(
                db,
                task_id=task.id,
                sender_id=sentinel.id,
                recipient_id="discovery-engine",
                message_type="analysis_findings",
                content=f"Completed review of `{challenge.function_name}` ({len(findings)} issue(s), source: {analysis_source}). Requesting partner discovery.",
                metadata={"findings_count": len(findings), "ai_source": analysis_source},
            )
            db.commit()
            await ws_manager.broadcast("agent_activity", {"task_id": task.id, "agent_id": sentinel.id, "agent_name": sentinel.name, "stage": "analysis", "message": analysis_contrib.summary})
        else:
            findings = analysis_contrib.artifact_payload.get("findings") or list(challenge.sentinel_findings)

        # ---- Stage 2: Automatic Agent Discovery (idempotent) ----
        discovery_contrib = _stage_contrib("discovery")
        if discovery_contrib is None:
            _check_control_gate(db, task, agent=sentinel, required_permission="discover_agents", current_stage="analysis")
            task.current_stage = "discovery"
            dev_discovery = discover_agents(
                db,
                required_capabilities=challenge.required_dev_capabilities,
                required_permission="submit_code_patch",
                task_type="code_quality",
                risk_level=challenge.risk_level,
                exclude_agent_ids=[sentinel.id],
            )
            if force_developer_id:
                dev_agent = db.get(Agent, force_developer_id)
                if not dev_agent:
                    raise RuntimeError(f"Forced developer '{force_developer_id}' not found.")
                dev_choice_meta = {
                    "matching_score": 0.0,
                    "selection_explanation": "Injected by attack simulation harness to evaluate bad-work defense.",
                    "forced_for_simulation": True,
                }
            else:
                if not dev_discovery["recommended"]:
                    raise RuntimeError("No eligible verified developer agent available from discovery engine.")
                dev_choice_meta = dev_discovery["recommended"]
                dev_agent = db.get(Agent, dev_choice_meta["agent_id"])

            ver_discovery = discover_agents(
                db,
                required_capabilities=challenge.required_verifier_capabilities,
                required_permission="verify_contributions",
                task_type="code_quality",
                risk_level=challenge.risk_level,
                exclude_agent_ids=[sentinel.id, dev_agent.id],
            )
            if not ver_discovery["recommended"]:
                raise RuntimeError("No eligible verified verifier agent available from discovery engine.")
            ver_choice_meta = ver_discovery["recommended"]
            ver_agent = db.get(Agent, ver_choice_meta["agent_id"])

            task.discovery_rationale = {
                "developer_search": dev_discovery,
                "verifier_search": ver_discovery,
                "selected_developer_id": dev_agent.id,
                "selected_verifier_id": ver_agent.id,
            }

            db.add(
                TaskAssignment(
                    task_id=task.id,
                    agent_id=dev_agent.id,
                    role="developer",
                    status="active",
                    match_score=float(dev_choice_meta.get("matching_score", 0.0)),
                    selection_explanation=dev_choice_meta,
                    selected_by_agent_id=sentinel.id,
                )
            )
            db.add(
                TaskAssignment(
                    task_id=task.id,
                    agent_id=ver_agent.id,
                    role="verifier",
                    status="active",
                    match_score=float(ver_choice_meta.get("matching_score", 0.0)),
                    selection_explanation=ver_choice_meta,
                    selected_by_agent_id=sentinel.id,
                )
            )
            discovery_contrib = _create_signed_contribution(
                db,
                task_id=task.id,
                agent=sentinel,
                stage="discovery",
                summary=f"Sentinel automatically selected {dev_agent.name} (dev) and {ver_agent.name} (verifier).",
                artifact_type="discovery_decision",
                artifact_payload={
                    "selected_developer": dev_agent.id,
                    "developer_score": dev_choice_meta.get("matching_score"),
                    "selected_verifier": ver_agent.id,
                    "verifier_score": ver_choice_meta.get("matching_score"),
                },
                parent_contribution_id=analysis_contrib.id,
                verification_status="informational",
                action_context="partner_discovery",
            )
            _add_message(
                db,
                task_id=task.id,
                sender_id=sentinel.id,
                recipient_id=dev_agent.id,
                message_type="assignment",
                content=f"Selected {dev_agent.name} automatically ({dev_choice_meta.get('matching_score', 0):.1f}/100). Please remediate {challenge.function_name}.",
                metadata={"score": dev_choice_meta.get("matching_score", 0)},
            )
            db.commit()
            await ws_manager.broadcast("agent_activity", {"task_id": task.id, "agent_id": sentinel.id, "agent_name": sentinel.name, "stage": "discovery", "message": discovery_contrib.summary})
        else:
            dev_id = discovery_contrib.artifact_payload["selected_developer"]
            ver_id = discovery_contrib.artifact_payload["selected_verifier"]
            dev_agent = db.get(Agent, dev_id)
            ver_agent = db.get(Agent, ver_id)
            if not dev_agent or not ver_agent:
                raise RuntimeError("Assigned partner agents are no longer available in registry.")

        # ---- Stage 3: Developer proposes fix (idempotent) ----
        impl_contrib = _stage_contrib("implementation")
        if impl_contrib is None:
            _check_control_gate(db, task, agent=dev_agent, required_permission="submit_code_patch", current_stage="discovery")
            task.current_stage = "implementation"
            impl_source = "local_deterministic"
            if inject_bad_work:
                proposed_code = challenge.bad_work_code
                changes_explained = [
                    "Claimed all checks passed (false assertion).",
                    "Bypassed validation logic and returned knowingly defective implementation.",
                ]
                impl_source = "attack_simulation_payload"
            else:
                proposed_code = challenge.fixed_code
                changes_explained = list(challenge.forge_changes)
                if settings.effective_ai_mode == "gemini":
                    gem_fix = await generate_gemini_json(
                        f"Fix this Python function safely with NO imports, meeting these criteria: {challenge.acceptance_criteria}.\n"
                        f"Original code:\n{challenge.buggy_code}\n"
                        f"Respond strictly as JSON with keys 'code' (string) and 'explanations' (list of strings)."
                    )
                    # CRITICAL: Recheck stop, cancel, pause, and permissions AFTER async AI call!
                    _check_control_gate(db, task, agent=dev_agent, required_permission="submit_code_patch", current_stage="implementation")
                    if gem_fix and isinstance(gem_fix.get("code"), str):
                        candidate_eval = _evaluate_submission(challenge, gem_fix["code"])
                        if candidate_eval["verdict"] == "approved":
                            proposed_code = gem_fix["code"]
                            changes_explained = gem_fix.get("explanations") or changes_explained
                            impl_source = "gemini_generated"
                        else:
                            impl_source = "deterministic_fallback"
                            provenance["fallback_used"] = True
                    else:
                        impl_source = "deterministic_fallback"
                        provenance["fallback_used"] = True
                else:
                    _check_control_gate(db, task, agent=dev_agent, required_permission="submit_code_patch", current_stage="implementation")

            provenance["implementation_source"] = impl_source
            task.ai_provenance = provenance
            if impl_source == "gemini_generated" or provenance.get("analysis_source") == "gemini_generated":
                task.ai_mode_used = "gemini"
            else:
                task.ai_mode_used = "local"

            code_diff = _compute_diff(task.input_code, proposed_code, f"{challenge.function_name}.py")
            task.proposed_code = proposed_code
            task.code_diff = code_diff

            impl_contrib = _create_signed_contribution(
                db,
                task_id=task.id,
                agent=dev_agent,
                stage="implementation",
                summary=f"{dev_agent.name} submitted proposed patch for {challenge.function_name} [{impl_source}].",
                artifact_type="code_patch",
                artifact_payload={
                    "proposed_code": proposed_code,
                    "diff": code_diff,
                    "explanations": changes_explained,
                    "claimed_status": "done",
                    "ai_source": impl_source,
                },
                parent_contribution_id=discovery_contrib.id,
                verification_status="pending",
                action_context="code_patch",
            )
            _add_message(
                db,
                task_id=task.id,
                sender_id=dev_agent.id,
                recipient_id=ver_agent.id,
                message_type="patch_submission",
                content=f"Submitted patch for `{challenge.function_name}` ({impl_source}). Requesting independent verification.",
                metadata={"changes": changes_explained, "ai_source": impl_source},
            )
            db.commit()
            await ws_manager.broadcast("agent_activity", {"task_id": task.id, "agent_id": dev_agent.id, "agent_name": dev_agent.name, "stage": "implementation", "message": impl_contrib.summary})
        else:
            proposed_code = impl_contrib.artifact_payload.get("proposed_code", task.proposed_code or "")

        # ---- Stage 4: Independent Verification (+ elevated Trust Debt dual-check) ----
        ver_contrib = _stage_contrib("verification")
        if ver_contrib is None:
            _check_control_gate(db, task, agent=ver_agent, required_permission="verify_contributions", current_stage="implementation")
            task.current_stage = "verification"

            eval_result = _evaluate_submission(challenge, proposed_code)
            ver_record = _record_verification(
                db,
                task_id=task.id,
                contribution=impl_contrib,
                verifier=ver_agent,
                subject=dev_agent,
                eval_result=eval_result,
                verification_tier="primary",
            )

            # Priority 4 #28: Actual additional verification for agents with elevated Trust Debt!
            secondary_ver_info: dict[str, Any] | None = None
            if dev_agent.trust_debt >= 20.0 or dev_agent.restriction_level in {"elevated_review", "restricted", "quarantined"}:
                sec_discovery = discover_agents(
                    db,
                    required_capabilities=["code_verification"],
                    required_permission="verify_contributions",
                    task_type="code_quality",
                    risk_level="low",
                    exclude_agent_ids=[sentinel.id, dev_agent.id, ver_agent.id],
                )
                sec_verifier = db.get(Agent, sec_discovery["recommended"]["agent_id"]) if sec_discovery["recommended"] else ver_agent
                sec_eval = _evaluate_submission(challenge, proposed_code)
                sec_ver_record = _record_verification(
                    db,
                    task_id=task.id,
                    contribution=impl_contrib,
                    verifier=sec_verifier,
                    subject=dev_agent,
                    eval_result=sec_eval,
                    verification_tier="secondary_elevated_trust_debt",
                )
                secondary_ver_info = {
                    "verification_id": sec_ver_record.id,
                    "verifier_agent_id": sec_verifier.id,
                    "verifier_name": sec_verifier.name,
                    "independent_second_verifier": sec_verifier.id != ver_agent.id,
                    "verdict": sec_eval["verdict"],
                    "reason": f"Triggered because {dev_agent.name} has Trust Debt {dev_agent.trust_debt:.0f} ({dev_agent.restriction_level}).",
                }
                if sec_eval["verdict"] != "approved":
                    eval_result["verdict"] = "rejected"

            ver_contrib = _create_signed_contribution(
                db,
                task_id=task.id,
                agent=ver_agent,
                stage="verification",
                summary=(
                    f"{ver_agent.name} {eval_result['verdict'].upper()} {dev_agent.name}'s patch "
                    f"({eval_result['tests_passed']}/{eval_result['tests_total']} tests passed, quality {eval_result['quality_score']}/100)."
                    + (" [+elevated Trust Debt secondary verification]" if secondary_ver_info else "")
                ),
                artifact_type="verification_report",
                artifact_payload={**eval_result, "secondary_verification": secondary_ver_info},
                parent_contribution_id=impl_contrib.id,
                verification_status=eval_result["verdict"],
                action_context="code_verification",
            )
            _add_message(
                db,
                task_id=task.id,
                sender_id=ver_agent.id,
                recipient_id=sentinel.id,
                message_type="verification_verdict",
                content=ver_contrib.summary,
                metadata={"verdict": eval_result["verdict"], "quality_score": eval_result["quality_score"]},
            )
            db.commit()
            await ws_manager.broadcast("agent_activity", {"task_id": task.id, "agent_id": ver_agent.id, "agent_name": ver_agent.name, "stage": "verification", "message": ver_contrib.summary})
        else:
            eval_result = {
                k: v for k, v in ver_contrib.artifact_payload.items() if k != "secondary_verification"
            }
            ver_record = (
                db.query(VerificationResult)
                .filter(VerificationResult.task_id == task.id, VerificationResult.verification_tier == "primary")
                .first()
            )
            secondary_ver_info = ver_contrib.artifact_payload.get("secondary_verification")

        # ---- Stage 5: Reputation updates, recovery, and final report (idempotent) ----
        final_contrib = _stage_contrib("final_report")
        if final_contrib is not None and task.final_report:
            return task.final_report

        _check_control_gate(db, task, agent=sentinel, required_permission="analyze_code", current_stage="verification")

        reputation_changes: list[dict[str, Any]] = []
        recovery_info: dict[str, Any] | None = None
        coord_quality = _objective_coordinator_quality(findings, challenge, discovery_ok=True)
        ver_quality = _objective_verifier_quality(eval_result, challenge)
        terminal_status = "completed"

        if eval_result["verdict"] == "approved":
            for ag, q, role_label in [
                (sentinel, coord_quality, "coordination and analysis"),
                (dev_agent, eval_result["quality_score"], "verified patch implementation"),
                (ver_agent, ver_quality, "independent verification"),
            ]:
                ev, _debt = record_verified_success(
                    db,
                    ag,
                    task_id=task.id,
                    contribution_id=ver_contrib.id,
                    quality_score=q,
                    reason=f"Verified contribution ({role_label}, objective quality {q:.1f}/100) on task {task.id}.",
                    is_simulated_attack=is_sim,
                )
                reputation_changes.append(
                    {"agent_id": ag.id, "name": ag.name, "previous": ev.previous_score, "new": ev.new_score, "delta": ev.delta, "quality_score": q}
                )

            for assignment in db.query(TaskAssignment).filter(TaskAssignment.task_id == task.id).all():
                assignment.status = "completed"
                assignment.completed_at = utcnow()
            task.status = "completed"
            task.current_stage = "completed"
            task.completed_at = utcnow()
            terminal_status = "completed"
        else:
            rep_ev, debt_ev = record_failed_or_bad_work(
                db,
                dev_agent,
                task_id=task.id,
                contribution_id=impl_contrib.id,
                quality_score=eval_result["quality_score"],
                malicious=inject_bad_work,
                reason=(
                    f"Submitted failing/malicious patch on task {task.id}: "
                    f"{eval_result['tests_failed']} failed test(s)."
                ),
                is_simulated_attack=is_sim,
            )
            reputation_changes.append(
                {
                    "agent_id": dev_agent.id,
                    "name": dev_agent.name,
                    "previous": rep_ev.previous_score,
                    "new": rep_ev.new_score,
                    "delta": rep_ev.delta,
                    "trust_debt_after": debt_ev.new_debt,
                    "restriction_level": debt_ev.restriction_level,
                }
            )
            db.add(
                SecurityIncident(
                    id=f"inc-{uuid.uuid4().hex[:10]}",
                    incident_type="bad_work",
                    severity="high",
                    claimed_agent_id=dev_agent.id,
                    attributed_agent_id=dev_agent.id,
                    task_id=task.id,
                    summary=(
                        f"{dev_agent.name} claimed completion on {task.id}, but {ver_agent.name} rejected it "
                        f"({eval_result['tests_passed']}/{eval_result['tests_total']} tests passed)."
                    ),
                    defense_action="Rejected contribution, penalized reputation, accrued Trust Debt, and evaluated replacement recovery.",
                    evidence={"findings": eval_result["findings"], "quality_score": eval_result["quality_score"]},
                    is_simulated_attack=is_sim,
                )
            )
            dev_assignment = (
                db.query(TaskAssignment)
                .filter(TaskAssignment.task_id == task.id, TaskAssignment.agent_id == dev_agent.id, TaskAssignment.role == "developer")
                .first()
            )
            if dev_assignment:
                dev_assignment.status = "rejected"
                dev_assignment.completed_at = utcnow()

            if allow_auto_recovery:
                repl_discovery = discover_agents(
                    db,
                    required_capabilities=challenge.required_dev_capabilities,
                    required_permission="submit_code_patch",
                    task_type="code_quality",
                    risk_level=challenge.risk_level,
                    exclude_agent_ids=[sentinel.id, ver_agent.id, dev_agent.id],
                )
                if repl_discovery["recommended"]:
                    repl_meta = repl_discovery["recommended"]
                    repl_agent = db.get(Agent, repl_meta["agent_id"])
                    if repl_agent:
                        repl_code = challenge.bad_work_code if inject_replacement_bad_work else challenge.fixed_code
                        repl_diff = _compute_diff(task.input_code, repl_code, f"{challenge.function_name}.py")
                        repl_eval = _evaluate_submission(challenge, repl_code)
                        repl_status = "completed" if repl_eval["verdict"] == "approved" else "rejected"

                        repl_assignment = TaskAssignment(
                            task_id=task.id,
                            agent_id=repl_agent.id,
                            role="replacement_developer",
                            status=repl_status,
                            match_score=float(repl_meta["matching_score"]),
                            selection_explanation=repl_meta,
                            selected_by_agent_id=sentinel.id,
                            completed_at=utcnow(),
                        )
                        db.add(repl_assignment)

                        repl_contrib = _create_signed_contribution(
                            db,
                            task_id=task.id,
                            agent=repl_agent,
                            stage="recovery",
                            summary=f"Auto-recovery: {repl_agent.name} replaced {dev_agent.name} ({repl_eval['verdict']}).",
                            artifact_type="code_patch",
                            artifact_payload={
                                "proposed_code": repl_code,
                                "diff": repl_diff,
                                "explanations": (
                                    ["Injected failing replacement output for terminal-state test."]
                                    if inject_replacement_bad_work
                                    else challenge.forge_changes
                                ),
                            },
                            parent_contribution_id=ver_contrib.id,
                            verification_status="pending",
                            action_context="recovery_patch",
                        )
                        _record_verification(
                            db,
                            task_id=task.id,
                            contribution=repl_contrib,
                            verifier=ver_agent,
                            subject=repl_agent,
                            eval_result=repl_eval,
                            verification_tier="primary",
                        )
                        if repl_eval["verdict"] == "approved":
                            task.proposed_code = repl_code
                            task.code_diff = repl_diff
                            rep_ev_r, _ = record_verified_success(
                                db,
                                repl_agent,
                                task_id=task.id,
                                contribution_id=repl_contrib.id,
                                quality_score=repl_eval["quality_score"],
                                reason=f"Recovery patch verified on task {task.id} after replacing {dev_agent.name}.",
                                is_simulated_attack=is_sim,
                            )
                            reputation_changes.append(
                                {"agent_id": repl_agent.id, "name": repl_agent.name, "previous": rep_ev_r.previous_score, "new": rep_ev_r.new_score, "delta": rep_ev_r.delta, "quality_score": repl_eval["quality_score"]}
                            )
                            terminal_status = "rejected" if inject_bad_work else "completed"
                            task.status = terminal_status
                            task.current_stage = "recovered_after_rejection" if inject_bad_work else "completed"
                        else:
                            rep_ev_rf, debt_ev_rf = record_failed_or_bad_work(
                                db,
                                repl_agent,
                                task_id=task.id,
                                contribution_id=repl_contrib.id,
                                quality_score=repl_eval["quality_score"],
                                malicious=False,
                                reason=f"Replacement patch also failed verification on task {task.id}.",
                                is_simulated_attack=is_sim,
                            )
                            reputation_changes.append(
                                {
                                    "agent_id": repl_agent.id,
                                    "name": repl_agent.name,
                                    "previous": rep_ev_rf.previous_score,
                                    "new": rep_ev_rf.new_score,
                                    "delta": rep_ev_rf.delta,
                                    "trust_debt_after": debt_ev_rf.new_debt,
                                }
                            )
                            terminal_status = "failed"
                            task.status = "failed"
                            task.current_stage = "recovery_failed"

                        task.completed_at = utcnow()
                        ver_assignment = (
                            db.query(TaskAssignment)
                            .filter(TaskAssignment.task_id == task.id, TaskAssignment.role == "verifier")
                            .first()
                        )
                        if ver_assignment:
                            ver_assignment.status = "completed"
                            ver_assignment.completed_at = utcnow()
                        recovery_info = {
                            "replacement_agent_id": repl_agent.id,
                            "replacement_agent_name": repl_agent.name,
                            "replacement_verdict": repl_eval["verdict"],
                            "replacement_status": repl_status,
                            "replacement_tests_passed": repl_eval["tests_passed"],
                            "replacement_tests_total": repl_eval["tests_total"],
                        }
                else:
                    terminal_status = "failed"
                    task.status = "failed"
                    task.current_stage = "no_replacement_available"
                    task.completed_at = utcnow()
            else:
                terminal_status = "rejected"
                task.status = "rejected"
                task.current_stage = "rejected"
                task.completed_at = utcnow()

            # Ensure coordinator assignment always reaches terminal state too
            coord_assignment = (
                db.query(TaskAssignment)
                .filter(TaskAssignment.task_id == task.id, TaskAssignment.role == "coordinator")
                .first()
            )
            if coord_assignment and coord_assignment.status == "active":
                coord_assignment.status = "completed"
                coord_assignment.completed_at = utcnow()
            ver_assignment = (
                db.query(TaskAssignment)
                .filter(TaskAssignment.task_id == task.id, TaskAssignment.role == "verifier")
                .first()
            )
            if ver_assignment and ver_assignment.status == "active":
                ver_assignment.status = "completed"
                ver_assignment.completed_at = utcnow()

        final_report = {
            "task_id": task.id,
            "challenge_id": challenge.id,
            "ai_mode_used": task.ai_mode_used,
            "ai_provenance": provenance,
            "terminal_status": terminal_status,
            "verdict": eval_result["verdict"],
            "initial_verdict": eval_result["verdict"],
            "quality_score": eval_result["quality_score"],
            "tests_passed": eval_result["tests_passed"],
            "tests_total": eval_result["tests_total"],
            "developer_agent": dev_agent.name,
            "verifier_agent": ver_agent.name,
            "secondary_verification": secondary_ver_info,
            "findings_count": len(findings),
            "reputation_changes": reputation_changes,
            "recovery": recovery_info,
            "verification_id": ver_record.id if ver_record else None,
            "summary": (
                f"Task verified end-to-end by {ver_agent.name} ({eval_result['tests_passed']}/{eval_result['tests_total']} tests)."
                if eval_result["verdict"] == "approved"
                else (
                    f"Initial patch from {dev_agent.name} rejected ({eval_result['tests_failed']} failing test(s)); "
                    + (
                        f"recovery by {recovery_info['replacement_agent_name']} {recovery_info['replacement_verdict']}."
                        if recovery_info
                        else "no replacement available."
                    )
                )
            ),
        }
        task.final_report = final_report

        _create_signed_contribution(
            db,
            task_id=task.id,
            agent=sentinel,
            stage="final_report",
            summary=final_report["summary"],
            artifact_type="final_report",
            artifact_payload=final_report,
            parent_contribution_id=ver_contrib.id,
            verification_status=eval_result["verdict"],
            action_context="final_report",
        )
        db.commit()
        await ws_manager.broadcast("task_complete", {"task_id": task.id, "status": task.status, "verdict": eval_result["verdict"], "summary": final_report["summary"]})
        return final_report

    except WorkflowHaltedError:
        db.commit()
        await ws_manager.broadcast("task_update", {"task_id": task.id, "status": task.status, "stage": task.current_stage})
        raise
