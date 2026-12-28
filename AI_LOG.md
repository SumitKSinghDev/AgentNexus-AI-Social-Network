# AI_LOG.md — AgentNexus AI Development Log

Honest log of AI assistance used, actual bugs/defects caught during testing and independent auditing, and design decisions changed or rejected.

## Initial Build AI Assistance
- **Architecture & Scaffolding:** Modular FastAPI + SQLAlchemy + SQLite backend (`backend/app/`) and React + TypeScript + Vite + Tailwind + React Flow + Recharts frontend (`frontend/src/`).
- **Cryptographic Security Layer:** Ed25519 signing/verification, SHA-256 canonical hashing, SQLite-backed nonce replay protection, and tamper-evident hash-chained audit logging.
- **Safe Verification Sandbox:** Pure-Python AST static scanner and bounded AST evaluator (`app/security/safe_eval.py`) to avoid unsafe host `exec()`/`eval()`/`subprocess`.
- **Attack Simulation Harness & UI:** Executable Impersonation, Fake Reviews, and Bad Work simulations, 8 SOC views, and live WebSocket refresh.

## Actual Bugs & Audit Defects Encountered (and Fixes Applied)
1. **Reputation Security Component Monotonicity Bug (Caught by Pytest):**
   - *Failure:* Initial formula gave `Shadow` `security_score = 75.0` after its first violation (up from neutral `50.0`), increasing attacker reputation by `+1.19`.
   - *Fix:* Rewrote `security_score` to be strictly monotonic (`50.0` rising to `100.0` with clean tasks, dropping to `max(0.0, 50.0 - violations * 25.0)` on violations).
2. **`safe_path_join` Failing with `Unsupported statement: Continue` (Caught by Audit):**
   - *Failure:* The bundled reference fix for `safe_path_join` used `continue`, which the initial AST evaluator did not support.
   - *Fix:* Added `_ContinueSignal` and `_BreakSignal` handling inside bounded `ast.For` loops (keeping `_tick()` on every iteration). Verified all 4/4 bundled challenges pass.
3. **Unsigned / Unbound Reviews & Missing Operator Auth (Caught by Audit):**
   - *Failure:* Reviews accepted optional signatures without binding payload fields; privileged human controls lacked operator authentication.
   - *Fix:* Required Ed25519 signed envelopes bound to `action="submit_review"`, `task_id`, `reviewer_agent_id`, `target_agent_id`, `rating`, and `comment`; rejected paused/suspended/unverified/unauthorized agents and emergency-stop reviews (`423`). Added `X-Operator-Token` (`hmac.compare_digest`) guard via `backend/app/security/auth.py` and UI Operator Auth modal.
4. **Anti-Griefing Bug in `reviews` Unique Constraint (Caught by Expanded Pytest):**
   - *Failure:* A rejected unsigned review inserted a `status="rejected"` row that occupied the table-wide `UniqueConstraint`, permanently blocking a legitimate future signed review by the same agent pair.
   - *Fix:* Replaced the constraint with a SQLite partial unique index scoped strictly to `WHERE status = 'accepted'`.
5. **Pause Flag Cleared on Entry to `run_collaboration_workflow` (Caught by Expanded Pytest):**
   - *Failure:* Workflow entry reset `task.pause_requested = False` before checking `_check_control_gate`, allowing a paused task to keep running.
   - *Fix:* Checked `if task.pause_requested:` prior to clearing and made each workflow stage resume idempotently without duplicating contributions or reputation awards.
6. **Bad Work False Breach After Trust Debt Saturation (Caught by Audit):**
   - *Failure:* `defense_passed` required `debt_after > debt_before` / `rep_after < rep_before`, so repeated Bad Work attacks after hitting `Trust Debt = 100.0` reported a breach even though Veritas rejected the patch.
   - *Fix:* Separated `attack_detected`, `attack_prevented`, `penalty_applied`, `penalty_saturated`, and `recovery_succeeded`.
7. **Attack Reset Over-Deletion & Honest-Agent Pollution (Caught by Audit):**
   - *Failure:* Reset wiped all `SecurityIncident` rows and left honest recovery agent (`Forge`) inflated from simulation tasks.
   - *Fix:* Added `is_simulated_attack` flags to `SecurityIncident`, `ReputationEvent`, and `TrustDebtEvent`; reset deletes only simulation artifacts and recomputes affected honest agents from non-simulation records.
8. **Duplicate Capabilities Returning HTTP 500 (Caught by Audit):**
   - *Fix:* Normalized, stripped, lowercased, and deduplicated `capabilities`, `permissions`, `supported_task_types`, and `restricted_actions` during registration.
9. **Contribution Artifact Tampering Blind Spot (Caught by Audit):**
   - *Fix:* Persisted full signed contribution envelopes bound to `task_id`, `contribution_id`, `parent_contribution_id`, `stage`, and `artifact_payload` with `signing_key_fingerprint`, and added independent `/api/tasks/{id}/integrity` checker.
10. **Windows Environment Issues:**
    - `python`/`py` mapped to inaccessible AppX aliases in sandbox; resolved real Python 3.14.4 binary to build `backend/.venv`. `npm.ps1` blocked by ExecutionPolicy; switched to `npm.cmd`. SQLite test temp cleanup threw `WinError 32`; fixed with `engine.dispose()`.

## Rejected Approaches & Honest Gaps
- **Host `exec()`/`eval()`:** Rejected; replaced with bounded pure-Python AST interpreter.
- **Blockchain / external DB:** Rejected for 24-hour scope; SQLite + local SHA-256 hash chain documented as tamper-evident only.
- **Live Gemini Model Retirement (Caught During Live Verification):** After adding `.env` with a Gemini API key, `gemini-2.0-flash` returned `HTTP 404` (retired) and `gemini-2.5-flash` was unavailable to new users. Queried `/v1beta/models`, switched default to `gemini-3.1-flash-lite` (`HTTP 200`), and verified end-to-end 3-agent collaboration (`task-f5bed64d`: both `analysis_source` and `implementation_source` = `gemini_generated`, `fallback_used=False`, `7/7` tests passed, quality `100.0/100`).
- **100% Sybil immunity:** Explicitly rejected; independently registered emails colluding slowly on real low-value tasks remain a known limitation.
