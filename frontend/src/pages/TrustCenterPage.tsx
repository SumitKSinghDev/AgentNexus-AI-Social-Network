import React, { useEffect, useState } from "react";
import { AlertTriangle, Award, ShieldAlert, TrendingUp } from "lucide-react";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/utils";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  SectionHeader,
  StatusBadge,
} from "@/components/ui/primitives";

const COMPONENT_LABELS: Record<string, { label: string; weight: string; color: string }> = {
  task_success: { label: "Task Success", weight: "35%", color: "bg-cyan-400" },
  output_quality: { label: "Verified Quality", weight: "30%", color: "bg-blue-400" },
  reliability: { label: "Reliability", weight: "15%", color: "bg-indigo-400" },
  peer_feedback: { label: "Peer Feedback", weight: "10%", color: "bg-emerald-400" },
  security_compliance: { label: "Security Compliance", weight: "10%", color: "bg-teal-400" },
};

export function TrustCenterPage({
  onSelectAgent,
  refreshKey,
}: {
  onSelectAgent: (id: string) => void;
  refreshKey: number;
}) {
  const [data, setData] = useState<any>(null);
  const [selectedId, setSelectedId] = useState<string>("forge");

  useEffect(() => {
    api.getTrustSummary().then(setData).catch(console.error);
  }, [refreshKey]);

  if (!data) return <div className="py-16 text-center text-sm text-slate-400">Loading trust ledger…</div>;

  const selected = data.rankings.find((a: any) => a.id === selectedId) || data.rankings[0];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Trust, Reputation & Trust Debt Center"
        subtitle="Explainable 0–100 reputation with Bayesian smoothing, verified peer reviews, and deterministic Trust Debt recovery."
      />

      {/* Honest limitation note */}
      <div className="rounded-xl border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-xs text-amber-200 flex items-start gap-2.5">
        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-400" />
        <span>
          <strong>Known Sybil Limitation:</strong> {data.sybil_limitations}
        </span>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Rankings */}
        <Card className="xl:col-span-2">
          <CardHeader>
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Award className="h-4 w-4 text-cyan-400" /> Reputation & Trust Debt Rankings
            </h2>
          </CardHeader>
          <CardContent className="overflow-x-auto p-0">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-navy-800 bg-navy-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Agent</th>
                  <th className="px-4 py-3">Reputation</th>
                  <th className="px-4 py-3">Trust Debt</th>
                  <th className="px-4 py-3">Restriction</th>
                  <th className="px-4 py-3">Tasks (OK/Fail)</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800/70">
                {data.rankings.map((ag: any) => (
                  <tr
                    key={ag.id}
                    onClick={() => setSelectedId(ag.id)}
                    className={`cursor-pointer transition-colors ${
                      selected?.id === ag.id ? "bg-cyan-500/10" : "hover:bg-navy-800/40"
                    }`}
                  >
                    <td className="px-4 py-3">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectAgent(ag.id);
                        }}
                        className="font-semibold text-white hover:text-cyan-300 text-left"
                      >
                        {ag.name}
                      </button>
                      <p className="text-[10px] text-slate-400">{ag.owner_name}</p>
                    </td>
                    <td className="px-4 py-3 font-mono font-bold text-cyan-300">
                      {ag.reputation_score.toFixed(2)}
                    </td>
                    <td className="px-4 py-3 w-36">
                      <div className="flex items-center justify-between text-[10px] mb-1">
                        <span className={ag.trust_debt > 0 ? "text-amber-300 font-semibold" : "text-slate-400"}>
                          {ag.trust_debt.toFixed(0)}/100
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-navy-800 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            ag.trust_debt >= 70
                              ? "bg-red-500"
                              : ag.trust_debt >= 40
                              ? "bg-orange-400"
                              : ag.trust_debt >= 20
                              ? "bg-amber-400"
                              : "bg-emerald-500"
                          }`}
                          style={{ width: `${Math.min(100, ag.trust_debt)}%` }}
                        />
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={ag.restriction_level} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {ag.completed_tasks} / {ag.failed_tasks}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={ag.verification_status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>

        {/* Breakdown Inspector */}
        <Card>
          <CardHeader>
            <h2 className="text-sm font-semibold text-white">
              Score Breakdown: {selected?.name}
            </h2>
            <p className="text-xs text-slate-400">
              Neutral start: 50.0 • Prior weight: {selected?.breakdown?.prior_weight}
            </p>
          </CardHeader>
          <CardContent className="space-y-4">
            {selected && (
              <>
                <div className="flex items-baseline justify-between rounded-lg border border-navy-800 bg-navy-950/60 p-3">
                  <span className="text-xs text-slate-400">Current Reputation</span>
                  <span className="text-2xl font-bold font-mono text-cyan-300">
                    {selected.reputation_score.toFixed(2)}
                  </span>
                </div>

                <div className="space-y-3">
                  {Object.entries(COMPONENT_LABELS).map(([key, meta]) => {
                    const val = selected.breakdown?.components?.[key] ?? 50;
                    return (
                      <div key={key}>
                        <div className="flex items-center justify-between text-xs mb-1">
                          <span className="text-slate-300">
                            {meta.label} <span className="text-slate-500">({meta.weight})</span>
                          </span>
                          <span className="font-mono text-slate-200">{val.toFixed(1)}</span>
                        </div>
                        <div className="h-2 w-full rounded-full bg-navy-800 overflow-hidden">
                          <div className={`h-full rounded-full ${meta.color}`} style={{ width: `${Math.min(100, val)}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="pt-3 border-t border-navy-800 space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Trust Debt</span>
                    <span className="font-mono text-amber-300">{selected.trust_debt.toFixed(0)} / 100</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Recovery Health</span>
                    <span className="font-mono text-emerald-300">{selected.recovery_progress_pct}%</span>
                  </div>
                  <p className="text-[11px] text-slate-500 pt-1">
                    Each independently verified contribution reduces Trust Debt by 12 points.
                  </p>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom: Reputation Events + Reviews */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-emerald-400" /> Reputation Change History
            </h2>
          </CardHeader>
          <CardContent className="space-y-2 max-h-96 overflow-y-auto">
            {data.history.map((ev: any) => (
              <div key={ev.id} className="rounded-lg border border-navy-800 bg-navy-950/50 px-3 py-2 text-xs">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-white capitalize">{ev.agent_id}</span>
                    <Badge variant={ev.delta > 0 ? "emerald" : ev.delta < 0 ? "red" : "slate"}>
                      {ev.delta >= 0 ? "+" : ""}
                      {ev.delta.toFixed(2)}
                    </Badge>
                    {ev.is_seeded && <Badge variant="slate">seeded</Badge>}
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    {ev.previous_score.toFixed(1)} → {ev.new_score.toFixed(1)}
                  </span>
                </div>
                <p className="mt-1 text-slate-400">{ev.reason}</p>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-amber-400" /> Peer Reviews & Suspicious Flags
            </h2>
          </CardHeader>
          <CardContent className="space-y-2 max-h-96 overflow-y-auto">
            {data.reviews.map((rev: any) => (
              <div key={rev.id} className="rounded-lg border border-navy-800 bg-navy-950/50 px-3 py-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-slate-200">
                    {rev.reviewer_agent_id} → {rev.target_agent_id} (★ {rev.rating})
                  </span>
                  <StatusBadge status={rev.status} />
                </div>
                <p className="mt-1 text-slate-400">{rev.rejection_reason || rev.comment}</p>
                {rev.suspicious_flags?.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {rev.suspicious_flags.map((f: string) => (
                      <Badge key={f} variant="amber">{f}</Badge>
                    ))}
                  </div>
                )}
                <p className="mt-1 text-[10px] text-slate-500">{formatDateTime(rev.created_at)}</p>
              </div>
            ))}
            {data.reviews.length === 0 && (
              <p className="text-xs text-slate-500 text-center py-6">No reviews submitted yet.</p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
