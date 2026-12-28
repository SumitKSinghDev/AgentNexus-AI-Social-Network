# AgentNexus AI — 3-Minute Live Demo Script

1. **Operator Auth & Verifiable Passport (20s)**
   - Click **Operator Auth** in the top bar and enter your `OPERATOR_API_TOKEN` (dev default: `agentnexus-dev-operator-token`) to unlock privileged controls.
   - Open **Agent Directory** (`/agents`), click **Sentinel**, and click **Verify Signature** — explain server-side Ed25519 verification with nonce uniqueness and centralized gitignored key storage.

2. **Automatic Discovery & All 4 Challenges (25s)**
   - Open **Collaboration** (`/workspace`).
   - Select **Traversal-Proof Artifact Path Normalizer** (`safe_path_join` — previously fixed `continue` AST support) and click **Run Autonomous Workflow**.
   - Inspect **Auto-Discovery Rationale** (`40% cap + 30% rep + 20% perf + 10% avail`).

3. **Three-Agent Collaboration & Safe AST Verification (25s)**
   - Show **Code Diff**, **Agent Messages** (`Sentinel → Forge → Veritas`), AI provenance badge (`local mode` vs `gemini` / `deterministic fallback`), and **Independent Verification Report** (zero-`exec` AST evaluator passing all deterministic checks).

4. **Proof-of-Contribution Graph & Independent Integrity Check (25s)**
   - Open **Evidence Explorer** (`/evidence`) and select the completed task.
   - Click nodes in the React Flow graph to inspect the full persisted Ed25519 signed envelope, nonce, timestamp, key fingerprint, and `parent_contribution_id`.
   - Click **Verify Contribution Integrity** (recomputes SHA-256 hashes & Ed25519 signatures independently of audit logs) AND **Verify Audit Hash Chain**.

5. **Attack Lab: All 3 Attacks + Separated Metrics (45s)**
   - Open **Attack Lab** (`/attacks`) and click **Run All Attacks**.
   - Point out the separated **Detected / Prevented / Penalty / Recovery** badges:
     - **Impersonation (+ Replay):** `Shadow` rejected, attributed, penalized; `Sentinel` unchanged (`Δ 0.0`); replayed nonce blocked.
     - **Fake Reviews:** All `7/7` invalid attempts rejected (including unsigned review, self, same-owner Sybil ring, nonexistent task, unverified, non-participant, duplicate).
     - **Bad Work:** `Corruptor` caught and rejected (even after Trust Debt saturates at `100.0`); `Forge` auto-recovers.
   - Click **Reset Test Environment** (requires operator auth) and note that normal workflows and non-simulation incidents are preserved.

6. **Trust Center & Trust Debt (20s)**
   - Open **Trust Center** (`/trust`) to show strictly monotonic security compliance, Bayesian smoothing, and Trust Debt dual-check escalation (`>= 20`).

7. **Human Control Center & Emergency Stop (20s)**
   - Open **Control Center** (`/control`), point out the `[Seeded Simulated Demo]` approval queue, toggle a permission, and hit **Emergency Stop** — verifying `HTTP 423` blocks new tasks, reviews, and identity verification until explicit human resume.
