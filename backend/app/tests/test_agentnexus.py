"""Comprehensive security, correctness, and regression test suite for AgentNexus AI."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Isolated temp DB, keystore, and deterministic test operator token BEFORE importing app.
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = f"sqlite:///{(Path(_TMP_DIR.name) / 'test_agentnexus.db').as_posix()}"
os.environ["KEYSTORE_DIR"] = str(Path(_TMP_DIR.name) / "keys")
os.environ["AI_MODE"] = "local"
os.environ["SEED_DEMO_DATA"] = "true"
os.environ["OPERATOR_API_TOKEN"] = "test-operator-secret-token"

from app.config import settings  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentPermission,
    AuditLog,
    Contribution,
    ReputationEvent,
    SecurityIncident,
    Task,
    TaskAssignment,
    VerificationResult,
)
from app.security.crypto import generate_ed25519_keypair, sign_envelope, verify_signed_envelope  # noqa: E402
from app.security.keystore import ensure_agent_keypair, load_private_key_pem  # noqa: E402
from app.security.permissions import PermissionDeniedError, assert_agent_can_act  # noqa: E402
from app.security.safe_eval import static_security_scan  # noqa: E402
from app.services import collaboration as collab_mod  # noqa: E402
from app.services.reputation import (  # noqa: E402
    apply_reputation_update,
    apply_trust_debt_change,
    build_review_signed_payload,
)
from app.services.seed import seed_database  # noqa: E402

OP_HEADERS = {"X-Operator-Token": "test-operator-secret-token"}


def _sign_review(task_id: str, reviewer_id: str, target_id: str, rating: float, comment: str, payload_override=None):
    ensure_agent_keypair(reviewer_id)
    priv = load_private_key_pem(reviewer_id)
    payload = payload_override if payload_override is not None else build_review_signed_payload(
        task_id=task_id,
        reviewer_agent_id=reviewer_id,
        target_agent_id=target_id,
        rating=rating,
        comment=comment,
    )
    return sign_envelope(priv, reviewer_id, payload)


@pytest.fixture(scope="session", autouse=True)
def cleanup_engine():
    yield
    engine.dispose()


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    settings.operator_api_token = "test-operator-secret-token"
    settings.ai_mode = "local"
    settings.gemini_api_key = ""
    db = SessionLocal()
    try:
        seed_database(db, include_historical_tasks=True)
    finally:
        db.close()
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


# ---------------- Priority 1: Auth, Signatures & Review Security ---------------- #

def test_operator_auth_blocks_unauthorized_and_allows_valid_token(client: TestClient):
    protected_calls = [
        ("POST", "/api/system/emergency-stop", {"reason": "unauth"}),
        ("POST", "/api/system/resume", {"actor": "evil"}),
        ("POST", "/api/agents/forge/suspend", None),
        ("POST", "/api/agents/forge/unsuspend", None),
        ("POST", "/api/agents/forge/pause", None),
        ("POST", "/api/agents/forge/resume", None),
        ("POST", "/api/agents/forge/permissions", {"permission": "submit_code_patch", "granted": False}),
        ("POST", "/api/attacks/reset", None),
        ("POST", "/api/approvals/appr-demo-01/decide", {"decision": "approved", "note": "spoof"}),
    ]
    for method, url, body in protected_calls:
        r_missing = client.request(method, url, json=body)
        assert r_missing.status_code == 401, f"{url} missing token returned {r_missing.status_code}"
        r_bad = client.request(method, url, json=body, headers={"X-Operator-Token": "wrong-token"})
        assert r_bad.status_code == 403, f"{url} wrong token returned {r_bad.status_code}"

    # Valid token succeeds
    assert client.get("/api/auth/operator-verify", headers=OP_HEADERS).status_code == 200
    assert client.post("/api/agents/forge/pause", headers=OP_HEADERS).status_code == 200
    assert client.post("/api/agents/forge/resume", headers=OP_HEADERS).status_code == 200


def test_review_requires_valid_bound_signature_and_active_authorized_agent(client: TestClient):
    # 1. Unsigned review rejected
    r_unsigned = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.5,
            "comment": "Unsigned praise",
        },
    )
    assert r_unsigned.status_code == 400
    assert r_unsigned.json()["detail"]["error_code"] == "missing_signature"

    # 2. Unrelated signed message rejected
    unrelated_env = _sign_review(
        "task-seed-02", "veritas", "forge", 4.5, "Great!", payload_override={"action": "heartbeat", "ok": True}
    )
    r_unrelated = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.5,
            "comment": "Great!",
            "signed_envelope": unrelated_env,
        },
    )
    assert r_unrelated.status_code == 400
    assert r_unrelated.json()["detail"]["error_code"] == "unrelated_signed_message"

    # 3. Modified review contents rejected (signed rating 2.0, submitted rating 5.0)
    tampered_env = _sign_review("task-seed-02", "veritas", "forge", 2.0, "Average work")
    r_tampered = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 5.0,
            "comment": "Average work",
            "signed_envelope": tampered_env,
        },
    )
    assert r_tampered.status_code == 400
    assert r_tampered.json()["detail"]["error_code"] == "payload_mismatch"

    # 4. Paused agent review rejected
    client.post("/api/agents/veritas/pause", headers=OP_HEADERS)
    paused_env = _sign_review("task-seed-02", "veritas", "forge", 4.5, "Paused check")
    r_paused = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.5,
            "comment": "Paused check",
            "signed_envelope": paused_env,
        },
    )
    assert r_paused.status_code == 400
    assert "paused" in r_paused.json()["detail"]["reason"].lower()
    client.post("/api/agents/veritas/resume", headers=OP_HEADERS)

    # 5. Unauthorized agent without post_review permission rejected
    client.post(
        "/api/agents/veritas/permissions",
        json={"permission": "post_review", "granted": False},
        headers=OP_HEADERS,
    )
    unauth_env = _sign_review("task-seed-02", "veritas", "forge", 4.5, "No permission")
    r_unauth = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.5,
            "comment": "No permission",
            "signed_envelope": unauth_env,
        },
    )
    assert r_unauth.status_code == 400
    assert "post_review" in r_unauth.json()["detail"]["reason"].lower()
    client.post(
        "/api/agents/veritas/permissions",
        json={"permission": "post_review", "granted": True},
        headers=OP_HEADERS,
    )

    # 6. Emergency stop blocks reviews with HTTP 423
    client.post("/api/system/emergency-stop", json={"reason": "Stop test"}, headers=OP_HEADERS)
    stop_env = _sign_review("task-seed-02", "veritas", "forge", 4.5, "Blocked by stop")
    r_stop = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.5,
            "comment": "Blocked by stop",
            "signed_envelope": stop_env,
        },
    )
    assert r_stop.status_code == 423
    client.post("/api/system/resume", json={"actor": "operator-1"}, headers=OP_HEADERS)

    # 7. Valid bound signed review SUCCEEDS and replay is BLOCKED
    valid_env = _sign_review("task-seed-02", "veritas", "forge", 4.6, "Clean verified patch")
    r_ok = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.6,
            "comment": "Clean verified patch",
            "signed_envelope": valid_env,
        },
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["accepted"] is True

    r_replay = client.post(
        "/api/reviews",
        json={
            "task_id": "task-seed-02",
            "reviewer_agent_id": "veritas",
            "target_agent_id": "forge",
            "rating": 4.6,
            "comment": "Clean verified patch",
            "signed_envelope": valid_env,
        },
    )
    assert r_replay.status_code == 400
    assert r_replay.json()["detail"]["error_code"] == "replay_detected"


def test_agent_registration_deduplicates_capabilities_and_permissions(client: TestClient):
    resp = client.post(
        "/api/agents",
        json={
            "name": "Nova-QA",
            "role_title": "QA Specialist",
            "owner_id": "owner-nova",
            "owner_name": "Nova Labs",
            "capabilities": ["Code_Verification", "code_verification", " test_validation ", ""],
            "permissions": ["Read_Artifacts", "read_artifacts", "verify_contributions"],
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    caps = [c["capability"] for c in data["capabilities"]]
    perms = [p["permission"] for p in data["permissions"]]
    assert caps == ["code_verification", "test_validation"]
    assert perms == ["read_artifacts", "verify_contributions"]
    assert "BEGIN PRIVATE KEY" not in str(data)


# ---------------- Priority 2: All 4 Challenges, Terminal States, Async Cancel & Pause/Resume ---------------- #

@pytest.mark.parametrize("challenge_id", ["discount_calc", "safe_search_filter", "safe_path_join", "rate_limit_check"])
def test_all_four_collaboration_challenges_complete_cleanly(client: TestClient, challenge_id: str):
    resp = client.post("/api/tasks", json={"challenge_id": challenge_id, "auto_run": True})
    assert resp.status_code == 201, resp.text
    task = resp.json()
    assert task["status"] == "completed", f"{challenge_id} ended with {task['status']}: {task.get('final_report')}"
    assert task["final_report"]["verdict"] == "approved"
    assert task["final_report"]["tests_passed"] == task["final_report"]["tests_total"]

    # Every contribution passes independent integrity check!
    integ = client.get(f"/api/tasks/{task['id']}/integrity")
    assert integ.status_code == 200
    assert integ.json()["valid"] is True
    assert integ.json()["tampered_count"] == 0


@pytest.mark.asyncio
async def test_failed_replacement_reaches_valid_terminal_state():
    db = SessionLocal()
    try:
        task = collab_mod.create_collaboration_task(db, challenge_id="discount_calc", is_attack_simulation=True)
        db.commit()
        report = await collab_mod.run_collaboration_workflow(
            db,
            task,
            force_developer_id="corruptor",
            inject_bad_work=True,
            allow_auto_recovery=True,
            inject_replacement_bad_work=True,
        )
        db.refresh(task)
        assert task.status == "failed"
        assert task.completed_at is not None
        assert report["terminal_status"] == "failed"
        assert report["recovery"]["replacement_verdict"] == "rejected"
        assert report["recovery"]["replacement_status"] == "rejected"
        assignments = db.query(TaskAssignment).filter(TaskAssignment.task_id == task.id).all()
        by_role = {a.role: a.status for a in assignments}
        assert by_role["developer"] == "rejected"
        assert by_role["replacement_developer"] == "rejected"
        assert by_role["verifier"] == "completed"
        assert by_role["coordinator"] == "completed"
    finally:
        db.close()


@pytest.mark.asyncio
async def test_emergency_stop_and_permission_revocation_during_delayed_ai_call(monkeypatch):
    # Case A: Emergency stop activates while async AI call is in flight
    db = SessionLocal()
    try:
        settings.ai_mode = "gemini"
        settings.gemini_api_key = "fake-key-for-mocked-test"

        async def slow_ai_then_stop(_prompt: str):
            from app.security.permissions import get_system_state

            st = get_system_state(db)
            st.emergency_stopped = True
            st.stopped_reason = "Triggered mid-AI request"
            db.commit()
            return {"findings": [{"severity": "low", "type": "Mock", "issue": "Should not commit"}]}

        monkeypatch.setattr(collab_mod, "generate_gemini_json", slow_ai_then_stop)

        task = collab_mod.create_collaboration_task(db, challenge_id="discount_calc")
        db.commit()
        with pytest.raises(collab_mod.WorkflowHaltedError) as exc_info:
            await collab_mod.run_collaboration_workflow(db, task)
        assert exc_info.value.status == "cancelled"
        db.refresh(task)
        assert task.status == "cancelled"
        assert db.query(Contribution).filter(Contribution.task_id == task.id).count() == 0
    finally:
        db.close()

    # Case B: Permission revoked while async AI call is in flight
    db = SessionLocal()
    try:
        from app.security.permissions import get_system_state

        st = get_system_state(db)
        st.emergency_stopped = False
        db.commit()
        settings.ai_mode = "gemini"
        settings.gemini_api_key = "fake-key-for-mocked-test"

        async def slow_ai_then_revoke(_prompt: str):
            perm = (
                db.query(AgentPermission)
                .filter(AgentPermission.agent_id == "sentinel", AgentPermission.permission == "analyze_code")
                .first()
            )
            perm.granted = False
            db.commit()
            return {"findings": [{"severity": "low", "type": "Mock", "issue": "Should not commit"}]}

        monkeypatch.setattr(collab_mod, "generate_gemini_json", slow_ai_then_revoke)

        task2 = collab_mod.create_collaboration_task(db, challenge_id="discount_calc")
        db.commit()
        with pytest.raises(collab_mod.WorkflowHaltedError) as exc_info2:
            await collab_mod.run_collaboration_workflow(db, task2)
        assert exc_info2.value.status == "failed"
        db.refresh(task2)
        assert task2.status == "failed"
        assert db.query(Contribution).filter(Contribution.task_id == task2.id).count() == 0
    finally:
        db.close()


@pytest.mark.asyncio
async def test_pause_resume_idempotency_no_duplicate_contributions_or_reputation():
    db = SessionLocal()
    try:
        task = collab_mod.create_collaboration_task(db, challenge_id="rate_limit_check")
        db.commit()

        # Simulate stage 1 already finished before pause
        await collab_mod.run_collaboration_workflow(db, task)
        c_count_first = db.query(Contribution).filter(Contribution.task_id == task.id).count()
        rep_count_first = db.query(ReputationEvent).filter(ReputationEvent.task_id == task.id).count()

        # Re-running/resuming the finalized task must be strictly idempotent
        await collab_mod.run_collaboration_workflow(db, task)
        assert db.query(Contribution).filter(Contribution.task_id == task.id).count() == c_count_first
        assert db.query(ReputationEvent).filter(ReputationEvent.task_id == task.id).count() == rep_count_first

        # Also test resuming from mid-flight paused state after deleting only final stages
        task_p = collab_mod.create_collaboration_task(db, challenge_id="discount_calc")
        db.commit()
        task_p.pause_requested = True
        task_p.status = "paused"
        db.commit()
        with pytest.raises(collab_mod.WorkflowHaltedError) as exc_info:
            await collab_mod.run_collaboration_workflow(db, task_p)
        assert exc_info.value.status == "paused"

        # Now resume
        task_p.pause_requested = False
        db.commit()
        await collab_mod.run_collaboration_workflow(db, task_p)
        assert task_p.status == "completed"
        stages = [c.stage for c in db.query(Contribution).filter(Contribution.task_id == task_p.id).all()]
        assert len(stages) == len(set(stages)), f"Duplicate stages found: {stages}"
    finally:
        db.close()


@pytest.mark.asyncio
async def test_elevated_trust_debt_triggers_secondary_verification():
    db = SessionLocal()
    try:
        forge = db.get(Agent, "forge")
        apply_trust_debt_change(db, forge, event_type="failed_verification", reason="Test elevated review", custom_delta=25.0)
        db.commit()
        assert forge.restriction_level == "elevated_review"

        task = collab_mod.create_collaboration_task(db, challenge_id="discount_calc")
        db.commit()
        report = await collab_mod.run_collaboration_workflow(db, task)
        assert report["secondary_verification"] is not None
        sec_rows = (
            db.query(VerificationResult)
            .filter(VerificationResult.task_id == task.id, VerificationResult.verification_tier == "secondary_elevated_trust_debt")
            .all()
        )
        assert len(sec_rows) == 1
    finally:
        db.close()


# ---------------- Priority 3: Saturation & Isolated Reset ---------------- #

def test_repeated_bad_work_beyond_trust_debt_saturation(client: TestClient):
    for i in range(5):
        resp = client.post("/api/attacks/bad-work", json={"challenge_id": "discount_calc"})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["defense_passed"] is True, f"Round {i + 1} falsely reported breached: {data['summary']}"
        assert data["evidence"]["attack_detected"] is True
        assert data["evidence"]["attack_prevented"] is True
        if i >= 3:
            assert data["evidence"]["penalty_saturated"] is True
            assert data["reputation_impact"]["corruptor"]["trust_debt_after"] == 100.0


def test_attack_reset_isolates_simulation_and_preserves_normal_data(client: TestClient):
    # Create a real non-simulation task and record Forge's reputation
    real_task = client.post("/api/tasks", json={"challenge_id": "rate_limit_check", "auto_run": True}).json()
    forge_before_sim = client.get("/api/agents/forge").json()["reputation_score"]

    # Create an unrelated non-simulation security incident (emergency stop + resume)
    client.post("/api/system/emergency-stop", json={"reason": "Real drill incident"}, headers=OP_HEADERS)
    client.post("/api/system/resume", json={"actor": "operator-1"}, headers=OP_HEADERS)
    incidents_before = client.get("/api/incidents").json()
    assert any(i["incident_type"] == "emergency_stop" and not i["is_simulated_attack"] for i in incidents_before)

    # Run all 3 attacks (Forge participates in Bad Work recovery!)
    run_all = client.post("/api/attacks/run-all")
    assert run_all.status_code == 200
    assert run_all.json()["defended"] == 3

    # Reset with valid operator token
    rst = client.post("/api/attacks/reset", headers=OP_HEADERS)
    assert rst.status_code == 200

    # Non-simulation incident & task MUST survive; Forge reputation restored to pre-sim value!
    incidents_after = client.get("/api/incidents").json()
    assert len(incidents_after) == 1
    assert incidents_after[0]["incident_type"] == "emergency_stop"

    remaining_tasks = client.get("/api/tasks").json()
    remaining_ids = {t["id"] for t in remaining_tasks}
    assert real_task["id"] in remaining_ids
    assert all(not t["is_attack_simulation"] for t in remaining_tasks)

    forge_after_reset = client.get("/api/agents/forge").json()["reputation_score"]
    assert abs(forge_after_reset - forge_before_sim) < 0.5


# ---------------- Priority 4: Artifact Tampering Detection ---------------- #

def test_contribution_artifact_tampering_detected_even_when_audit_log_valid(client: TestClient):
    task = client.post("/api/tasks", json={"challenge_id": "safe_path_join", "auto_run": True}).json()
    task_id = task["id"]

    # Tamper directly with the stored contribution artifact_payload WITHOUT touching audit_logs
    db = SessionLocal()
    try:
        ctr = db.query(Contribution).filter(Contribution.task_id == task_id, Contribution.stage == "implementation").first()
        tampered = dict(ctr.artifact_payload)
        tampered["proposed_code"] = "def resolve_artifact_path(a, b): return 'HACKED'"
        ctr.artifact_payload = tampered
        db.commit()
    finally:
        db.close()

    # Audit log chain itself is STILL valid...
    assert client.get("/api/audit/verify").json()["valid"] is True

    # ...yet independent contribution integrity checker MUST catch the tampering!
    integ = client.get(f"/api/tasks/{task_id}/integrity").json()
    assert integ["valid"] is False
    assert integ["tampered_count"] >= 1
    bad_entry = next(r for r in integ["results"] if not r["valid"])
    assert bad_entry["checks"]["artifact_hash_matches"] is False
    assert bad_entry["checks"]["envelope_context_bound"] is False


def test_audit_log_hash_chain_tamper_detection_and_valid_signature_checks(client: TestClient):
    ok = client.get("/api/audit/verify").json()
    assert ok["valid"] is True

    db = SessionLocal()
    try:
        ensure_agent_keypair("sentinel")
        rogue_priv, _pub, _fp = generate_ed25519_keypair()
        rogue_env = sign_envelope(rogue_priv, "sentinel", {"ping": "forged"})
        res_rogue = verify_signed_envelope(db, rogue_env, consume_nonce=True)
        assert res_rogue.valid is False
        assert res_rogue.attributed_agent_id is None

        row = db.query(AuditLog).order_by(AuditLog.seq.asc()).first()
        row.action = "tampered_action_evil"
        db.commit()
    finally:
        db.close()

    bad = client.get("/api/audit/verify").json()
    assert bad["valid"] is False
    assert len(bad["broken_entries"]) >= 1
    assert static_security_scan("import os\ndef f(): return 1")[1]["passed"] is False


def test_reputation_boundaries():
    db = SessionLocal()
    try:
        agent = db.get(Agent, "patcher-bot")
        ev_high = apply_reputation_update(db, agent, event_type="task_verified", reason="clamp high", direct_delta=999.0)
        assert ev_high.new_score == 100.0
        ev_low = apply_reputation_update(db, agent, event_type="security_violation", reason="clamp low", direct_delta=-999.0)
        assert ev_low.new_score == 0.0
    finally:
        db.close()
