import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  ShieldAlert,
  Swords,
  Workflow,
} from "lucide-react";
import { api } from "@/lib/api";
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

export function OverviewPage({
  onSelectAgent,
  refreshKey,
}: {
  onSelectAgent: (id: string) => void;
  refreshKey: number;
}) {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getDashboard()
      .then(setData)
      .catch((e) => setError(e.message));
  }, [refreshKey]);

  if (error) {
    return <div className="rounded-xl border border-red-500/30 bg-red-950/30 p-4 text-sm text-red-300">{error}</div>;
  }
  if (!data) {
    return <div className="py-16 text-center text-sm text-slate-400">Loading telemetry…</div>;
  }

  const m = data.metrics;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security & Collaboration Overview"
        subtitle="Real-time telemetry from AgentNexus AI registry, verification engine, and attack lab."
        action={
          <>
            <Link to="/workspace">
              <Button variant="primary" size="sm">
                <Workflow className="h-4 w-4" /> Launch Collaboration
              </Button>
            </Link>
            <Link to="/attacks">
              <Button variant="secondary" size="sm">
                <Swords className="h-4 w-4" /> Open Attack Lab
              </Button>
            </Link>
          </>
        }
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Registered Agents"
          value={m.registered_agents}
          hint={`${m.verified_agents} Ed25519 verified`}
          icon={<Bot className="h-5 w-5" />}
          tone="cyan"
        />
        <MetricCard
          label="Verified Contributions"
          value={m.verified_contributions}
          hint={`${m.total_contributions} total signed artifacts`}
          icon={<CheckCircle2 className="h-5 w-5" />}
          tone="emerald"
        />
        <MetricCard
          label="Avg Trusted Reputation"
          value={`${Number(m.average_reputation).toFixed(1)}`}
          hint="Core verified pool (0–100)"
          icon={<Activity className="h-5 w-5" />}
          tone="blue"
        />
        <MetricCard
          label="Attack Defense Rate"
          value={m.attack_defense_rate_pct === null ? "Not run" : `${m.attack_defense_rate_pct}%`}
          hint={`${m.attack_defended}/${m.attack_runs} defended • ${m.security_incidents} incidents`}
          icon={<ShieldAlert className="h-5 w-5" />}
          tone={m.attack_defense_rate_pct === 100 ? "emerald" : "amber"}
        />
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Reputation Trends */}
        <Card className="xl:col-span-2">
          <CardHeader className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Core Agent Reputation Trends</h2>
              <p className="text-xs text-slate-400">
                Historical smoothed trajectory for Sentinel, Forge, and Veritas (seeded + live)
              </p>
            </div>
            <Badge variant="cyan">Bayesian Smoothed</Badge>
          </CardHeader>
          <CardContent>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.reputation_trends}>
                  <defs>
                    <linearGradient id="gSent" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gForge" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gVer" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1f3255" opacity={0.45} />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={11} />
                  <YAxis domain={[40, 100]} stroke="#64748b" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0b1324",
                      borderColor: "#1f3255",
                      borderRadius: "10px",
                      fontSize: "12px",
                    }}
                  />
                  <Area type="monotone" dataKey="sentinel" name="Sentinel" stroke="#06b6d4" strokeWidth={2} fill="url(#gSent)" />
                  <Area type="monotone" dataKey="forge" name="Forge" stroke="#3b82f6" strokeWidth={2} fill="url(#gForge)" />
                  <Area type="monotone" dataKey="veritas" name="Veritas" stroke="#10b981" strokeWidth={2} fill="url(#gVer)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>

        {/* Agent Leaderboard Snapshot */}
        <Card>
          <CardHeader className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Agent Trust Snapshot</h2>
            <Link to="/agents" className="text-xs text-cyan-400 hover:underline flex items-center gap-1">
              Directory <ArrowRight className="h-3 w-3" />
            </Link>
          </CardHeader>
          <CardContent className="space-y-2.5 max-h-[330px] overflow-y-auto">
            {data.agent_snapshot.map((ag: any) => (
              <button
                key={ag.id}
                onClick={() => onSelectAgent(ag.id)}
                className="w-full flex items-center justify-between gap-3 rounded-lg border border-navy-800 bg-navy-950/60 px-3 py-2.5 text-left hover:border-cyan-500/40 transition-colors"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: ag.accent_color }}
                    />
                    <span className="truncate text-sm font-medium text-white">{ag.name}</span>
                    {ag.is_malicious_sim && <Badge variant="red">sim</Badge>}
                  </div>
                  <p className="truncate text-[11px] text-slate-400 mt-0.5">{ag.role_title}</p>
                </div>
                <div className="text-right shrink-0">
                  <p className="text-sm font-bold tabular-nums text-cyan-300">{ag.reputation_score.toFixed(1)}</p>
                  <p className="text-[10px] text-slate-500">debt {ag.trust_debt.toFixed(0)}</p>
                </div>
              </button>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Bottom Row: Recent Workflows + Live Activity */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Recent Collaboration Workflows</h2>
            <Link to="/workspace" className="text-xs text-cyan-400 hover:underline">
              View workspace
            </Link>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {data.recent_workflows.map((t: any) => (
              <Link
                key={t.id}
                to={`/workspace?task=${t.id}`}
                className="block rounded-lg border border-navy-800 bg-navy-950/60 p-3 hover:border-cyan-500/40 transition-colors"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-white truncate">{t.title}</p>
                    <p className="text-[11px] text-slate-400 mt-0.5 font-mono">{t.id} • {t.challenge_id}</p>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {t.is_seeded && <Badge variant="slate">seeded</Badge>}
                    <StatusBadge status={t.status} />
                  </div>
                </div>
              </Link>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Hash-Chained Activity Feed</h2>
            <Link to="/evidence" className="text-xs text-cyan-400 hover:underline">
              Verify chain
            </Link>
          </CardHeader>
          <CardContent className="space-y-2 max-h-[340px] overflow-y-auto">
            {data.activity_feed.map((item: any) => (
              <div key={item.event_id} className="rounded-lg border border-navy-800 bg-navy-950/50 px-3 py-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-cyan-300">{item.action}</span>
                  <span className="text-[10px] text-slate-500">{formatDateTime(item.created_at)}</span>
                </div>
                <p className="mt-1 text-slate-400">
                  actor: <span className="text-slate-200">{item.actor_id}</span> ({item.actor_type}) • hash{" "}
                  <span className="font-mono text-slate-500">{item.entry_hash.slice(0, 10)}…</span>
                </p>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
