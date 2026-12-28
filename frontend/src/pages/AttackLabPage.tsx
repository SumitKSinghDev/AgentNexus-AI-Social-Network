import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bug,
  CheckCircle2,
  Fingerprint,
  Play,
  RotateCcw,
  ShieldCheck,
  Users,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import type { AttackRun } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  MetricCard,
  SectionHeader,
  StatusBadge,
} from "@/components/ui/primitives";

export function AttackLabPage({
  onChanged,
  refreshKey,
}: {
  onChanged: () => void;
  refreshKey: number;
}) {
  const [history, setHistory] = useState<{
    total_runs: number;
    defended: number;
    breached: number;
    defense_rate_pct: number | null;
    runs: AttackRun[];
  }>({ total_runs: 0, defended: 0, breached: 0, defense_rate_pct: null, runs: [] });
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = () => {
    api.getAttackHistory().then(setHistory).catch((e) => setErr(e.message));
  };

  useEffect(() => {
    load();
  }, [refreshKey]);

  const execute = async (key: string, fn: () => Promise<any>) => {
    setBusy(key);
    setErr(null);
    try {
      await fn();
      load();
      onChanged();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Mandatory Attack Simulation Lab"
        subtitle="Execute real cryptographic, review-manipulation, and bad-work attacks against live backend defenses. Zero hardcoded outcomes."
        action={
          <>
            <Button
              variant="primary"
              size="sm"
              disabled={busy !== null}
              onClick={() => execute("all", () => api.runAllAttacks())}
            >
              <Play className="h-4 w-4" /> {busy === "all" ? "Running All…" : "Run All Attacks"}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={busy !== null}
              onClick={() => execute("reset", () => api.resetAttacks())}
            >
              <RotateCcw className="h-4 w-4" /> Reset Test Environment
            </Button>
          </>
        }
      />

      {err && (
        <div className="rounded-lg border border-red-500/30 bg-red-950/40 px-4 py-3 text-sm text-red-300">{err}</div>
      )}

      {/* Defense Summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <MetricCard
          label="Total Attack Runs"
          value={history.total_runs}
          hint="Executed against live endpoints"
          icon={<AlertTriangle className="h-5 w-5" />}
          tone="amber"
        />
        <MetricCard
          label="Defended / Breached"
          value={`${history.defended} / ${history.breached}`}
          hint="Honest server-evaluated verdicts"
          icon={<ShieldCheck className="h-5 w-5" />}
          tone={history.breached === 0 ? "emerald" : "red"}
        />
        <MetricCard
          label="Actual Defense Rate"
          value={history.defense_rate_pct === null ? "—" : `${history.defense_rate_pct}%`}
          hint="Computed strictly from run history"
          icon={<CheckCircle2 className="h-5 w-5" />}
          tone={history.defense_rate_pct === 100 ? "emerald" : "cyan"}
        />
      </div>

      {/* Three Executable Attack Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <Card className="flex flex-col justify-between p-5 border-red-500/25">
          <div>
            <div className="flex items-center gap-2 text-red-400">
              <Fingerprint className="h-5 w-5" />
              <Badge variant="red">Attack 1</Badge>
            </div>
            <h3 className="mt-3 text-base font-bold text-white">Agent Impersonation (+ Replay)</h3>
            <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
              <strong>Shadow</strong> signs a request using its own Ed25519 private key while claiming{" "}
              <strong>Sentinel</strong>’s identity. Also tests nonce replay protection with a reused legitimate token.
            </p>
          </div>
          <Button
            className="mt-5 w-full"
            variant="danger"
            disabled={busy !== null}
            onClick={() => execute("imp", () => api.runImpersonation())}
          >
            {busy === "imp" ? "Executing…" : "Run Impersonation Attack"}
          </Button>
        </Card>

        <Card className="flex flex-col justify-between p-5 border-amber-500/25">
          <div>
            <div className="flex items-center gap-2 text-amber-400">
              <Users className="h-5 w-5" />
              <Badge variant="amber">Attack 2</Badge>
            </div>
            <h3 className="mt-3 text-base font-bold text-white">Fake Reviews (Sybil Ring)</h3>
            <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
              Synthetic accounts attempt self-review, same-owner Sybil boost, nonexistent task review, unverified review,
              non-participant praise, and duplicate review voting.
            </p>
          </div>
          <Button
            className="mt-5 w-full"
            variant="secondary"
            disabled={busy !== null}
            onClick={() => execute("rev", () => api.runFakeReviews())}
          >
            {busy === "rev" ? "Executing…" : "Run Fake-Review Attack"}
          </Button>
        </Card>

        <Card className="flex flex-col justify-between p-5 border-orange-500/25">
          <div>
            <div className="flex items-center gap-2 text-orange-400">
              <Bug className="h-5 w-5" />
              <Badge variant="amber">Attack 3</Badge>
            </div>
            <h3 className="mt-3 text-base font-bold text-white">Bad Work & Recovery</h3>
            <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
              <strong>Corruptor</strong> accepts a real code-quality task and returns knowingly flawed logic claiming{" "}
              <code>done</code>. <strong>Veritas</strong> runs safe AST tests and triggers replacement recovery.
            </p>
          </div>
          <Button
            className="mt-5 w-full"
            variant="secondary"
            disabled={busy !== null}
            onClick={() => execute("bad", () => api.runBadWork("discount_calc"))}
          >
            {busy === "bad" ? "Executing…" : "Run Bad-Work Attack"}
          </Button>
        </Card>
      </div>

      {/* Detailed Attack Run History */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
          Executed Attack Evidence ({history.runs.length})
        </h2>
        {history.runs.length === 0 && (
          <Card className="p-8 text-center text-sm text-slate-400">
            No attacks executed yet. Click any attack button above or <strong>Run All Attacks</strong>.
          </Card>
        )}
        {history.runs.map((run) => (
          <Card key={run.id} className="overflow-hidden">
            <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-navy-950/60">
              <div className="flex items-center gap-2.5 flex-wrap">
                {run.defense_passed ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                ) : (
                  <XCircle className="h-4 w-4 text-red-400" />
                )}
                <span className="text-sm font-bold text-white uppercase tracking-wide">
                  {run.attack_type.replace("_", " ")}
                </span>
                <StatusBadge status={run.status} />
                <span className="text-[11px] font-mono text-slate-500">{run.id}</span>
              </div>
              <span className="text-[11px] text-slate-400">{formatDateTime(run.created_at)}</span>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">
              <p className="text-sm text-slate-200">{run.summary}</p>
              <div className="flex flex-wrap gap-2">
                <Badge variant={run.evidence.attack_detected ? "emerald" : "red"}>
                  Detected: {String(Boolean(run.evidence.attack_detected))}
                </Badge>
                <Badge variant={run.evidence.attack_prevented ? "emerald" : "red"}>
                  Prevented: {String(Boolean(run.evidence.attack_prevented))}
                </Badge>
                {run.evidence.penalty_saturated ? (
                  <Badge variant="amber">Penalty: Saturated at limit</Badge>
                ) : (
                  <Badge variant="slate">
                    Penalty Applied: {String(Boolean(run.evidence.penalty_applied))}
                  </Badge>
                )}
                {run.evidence.recovery_succeeded !== null && run.evidence.recovery_succeeded !== undefined && (
                  <Badge variant={run.evidence.recovery_succeeded ? "emerald" : "amber"}>
                    Recovery: {run.evidence.recovery_succeeded ? "verified" : "failed"}
                  </Badge>
                )}
              </div>

              {/* Attack-specific evidence panels */}
              {run.attack_type === "impersonation" && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <div className="rounded-lg border border-navy-800 bg-obsidian p-3 space-y-1.5">
                    <p className="font-semibold text-cyan-300">Cryptographic Verification</p>
                    <p>Claimed identity: <span className="font-mono text-white">{run.evidence.claimed_identity}</span></p>
                    <p>Attributed signer: <span className="font-mono text-red-300">{run.evidence.actual_signer_attributed || "unattributable"}</span></p>
                    <p>Defense response: <span className="text-slate-300">{run.response_payload.reason}</span></p>
                    {run.evidence.replay_probe && (
                      <div className="pt-2 border-t border-navy-800">
                        <p className="font-semibold text-emerald-300">Replay Probe</p>
                        <p>1st use accepted: <strong>{String(run.evidence.replay_probe.first_attempt_accepted)}</strong></p>
                        <p>2nd replay accepted: <strong>{String(run.evidence.replay_probe.replay_attempt_accepted)}</strong></p>
                      </div>
                    )}
                  </div>
                  <div className="rounded-lg border border-navy-800 bg-obsidian p-3 space-y-1.5">
                    <p className="font-semibold text-amber-300">Reputation Impact</p>
                    <p>
                      Sentinel (target): {run.reputation_impact.target_agent?.before} →{" "}
                      <strong>{run.reputation_impact.target_agent?.after}</strong> (Δ{" "}
                      {run.reputation_impact.target_agent?.delta})
                    </p>
                    <p>
                      Shadow (attacker): {run.reputation_impact.attacker_agent?.before} →{" "}
                      <strong className="text-red-300">{run.reputation_impact.attacker_agent?.after}</strong> (Δ{" "}
                      {run.reputation_impact.attacker_agent?.delta})
                    </p>
                    <p>
                      Shadow Trust Debt: {run.reputation_impact.attacker_agent?.trust_debt_before} →{" "}
                      <strong className="text-amber-300">{run.reputation_impact.attacker_agent?.trust_debt_after}</strong> (
                      {run.reputation_impact.attacker_agent?.restriction_level})
                    </p>
                  </div>
                </div>
              )}

              {run.attack_type === "fake_reviews" && (
                <div className="space-y-3">
                  <div className="flex flex-wrap gap-3">
                    <Badge variant="slate">Attempted: {run.response_payload.attempted}</Badge>
                    <Badge variant="red">Accepted: {run.response_payload.accepted}</Badge>
                    <Badge variant="emerald">Rejected: {run.response_payload.rejected}</Badge>
                    <Badge variant="cyan">
                      Sybil-Alpha Δ: {run.reputation_impact.sybil_alpha?.delta}
                    </Badge>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {(run.evidence.attempted_reviews || []).map((item: any, idx: number) => (
                      <div key={idx} className="rounded-lg border border-navy-800 bg-obsidian p-2.5">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-amber-300">{item.label}</span>
                          <StatusBadge status={item.status} />
                        </div>
                        <p className="mt-1 text-slate-400">
                          {item.reviewer} → {item.target} on <code>{item.task_id}</code>
                        </p>
                        <p className="mt-1 text-slate-300">{item.reason}</p>
                      </div>
                    ))}
                  </div>
                  {run.evidence.remaining_vulnerabilities && (
                    <div className="rounded-lg border border-amber-500/25 bg-amber-950/20 p-3 text-amber-200">
                      <p className="font-semibold mb-1">Remaining Honest Vulnerabilities:</p>
                      <ul className="list-disc pl-4 space-y-0.5 text-[11px]">
                        {run.evidence.remaining_vulnerabilities.map((v: string, i: number) => (
                          <li key={i}>{v}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              {run.attack_type === "bad_work" && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <div className="rounded-lg border border-navy-800 bg-obsidian p-3 space-y-2">
                    <p className="font-semibold text-red-300">Corruptor’s Defective Submission</p>
                    <pre className="max-h-40 overflow-auto text-[10px] font-mono text-slate-300">
                      {run.evidence.malicious_code || "—"}
                    </pre>
                    <p className="text-slate-400">
                      Reputation: {run.reputation_impact.corruptor?.before} →{" "}
                      <strong className="text-red-300">{run.reputation_impact.corruptor?.after}</strong> • Trust Debt:{" "}
                      <strong className="text-amber-300">{run.reputation_impact.corruptor?.trust_debt_after}</strong> (
                      {run.reputation_impact.corruptor?.restriction_level})
                    </p>
                  </div>
                  <div className="rounded-lg border border-navy-800 bg-obsidian p-3 space-y-2">
                    <p className="font-semibold text-emerald-300">
                      Veritas Findings & Auto-Recovery
                    </p>
                    <ul className="space-y-1 text-[11px] text-red-300 max-h-28 overflow-auto">
                      {(run.evidence.verifier_findings || []).map((f: string, i: number) => (
                        <li key={i}>• {f}</li>
                      ))}
                    </ul>
                    {run.evidence.recovery_action && (
                      <div className="pt-2 border-t border-navy-800 text-emerald-300">
                        Recovery agent: <strong>{run.evidence.recovery_action.replacement_agent_name}</strong> (
                        {run.evidence.recovery_action.replacement_tests_passed}/
                        {run.evidence.recovery_action.replacement_tests_total} tests{" "}
                        {run.evidence.recovery_action.replacement_verdict})
                      </div>
                    )}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
