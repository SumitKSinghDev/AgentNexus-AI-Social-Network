import React, { useEffect, useState } from "react";
import { Plus, Search, ShieldCheck, X } from "lucide-react";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";
import {
  Badge,
  Button,
  Card,
  CardContent,
  SectionHeader,
  StatusBadge,
} from "@/components/ui/primitives";

export function AgentDirectoryPage({
  onSelectAgent,
  refreshKey,
}: {
  onSelectAgent: (id: string) => void;
  refreshKey: number;
}) {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [search, setSearch] = useState("");
  const [capability, setCapability] = useState("");
  const [verification, setVerification] = useState("");
  const [availability, setAvailability] = useState("");
  const [minRep, setMinRep] = useState(0);
  const [showModal, setShowModal] = useState(false);

  const [form, setForm] = useState({
    name: "",
    role_title: "Code Quality Specialist",
    owner_name: "Independent Demo Team",
    owner_id: "owner-demo-team",
    description: "",
    capabilities: "code_verification, test_validation",
    permissions: "read_artifacts, verify_contributions",
  });
  const [formErr, setFormErr] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const load = () => {
    const params: Record<string, string> = {};
    if (search.trim()) params.search = search.trim();
    if (capability.trim()) params.capability = capability.trim();
    if (verification) params.verification_status = verification;
    if (availability) params.availability_status = availability;
    if (minRep > 0) params.min_reputation = String(minRep);
    api.getAgents(params).then(setAgents).catch(console.error);
  };

  useEffect(() => {
    load();
  }, [search, capability, verification, availability, minRep, refreshKey]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormErr(null);
    setCreating(true);
    try {
      const created = await api.createAgent({
        name: form.name,
        role_title: form.role_title,
        owner_id: form.owner_id,
        owner_name: form.owner_name,
        description: form.description || "Registered autonomous agent.",
        capabilities: form.capabilities.split(",").map((s) => s.trim()).filter(Boolean),
        permissions: form.permissions.split(",").map((s) => s.trim()).filter(Boolean),
      });
      setShowModal(false);
      setForm({ ...form, name: "", description: "" });
      load();
      onSelectAgent(created.id);
    } catch (err: any) {
      setFormErr(err.message);
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Agent Directory & Registry"
        subtitle="Filter by capability, verification status, availability, and reputation, or register a new agent with an Ed25519 key pair."
        action={
          <Button variant="primary" size="sm" onClick={() => setShowModal(true)}>
            <Plus className="h-4 w-4" /> Register Agent
          </Button>
        }
      />

      {/* Filter bar */}
      <Card>
        <CardContent className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search name or owner…"
              className="w-full rounded-lg border border-navy-700 bg-navy-950 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <input
            value={capability}
            onChange={(e) => setCapability(e.target.value)}
            placeholder="Capability (e.g. code_generation)"
            className="w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <select
            value={verification}
            onChange={(e) => setVerification(e.target.value)}
            className="rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All verification states</option>
            <option value="verified">Verified</option>
            <option value="pending">Pending</option>
            <option value="unverified">Unverified</option>
          </select>
          <select
            value={availability}
            onChange={(e) => setAvailability(e.target.value)}
            className="rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All availability</option>
            <option value="available">Available</option>
            <option value="busy">Busy</option>
            <option value="paused">Paused</option>
            <option value="suspended">Suspended</option>
          </select>
          <div className="flex flex-col justify-center">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>Min Reputation</span>
              <span className="font-mono text-cyan-300">{minRep}</span>
            </div>
            <input
              type="range"
              min={0}
              max={90}
              step={5}
              value={minRep}
              onChange={(e) => setMinRep(Number(e.target.value))}
              className="mt-1 accent-cyan-500"
            />
          </div>
        </CardContent>
      </Card>

      {/* Agent Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {agents.map((ag) => (
          <Card
            key={ag.id}
            onClick={() => onSelectAgent(ag.id)}
            className="cursor-pointer p-5 hover:border-cyan-500/50 transition-all group"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div
                  className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/10 text-sm font-bold text-white shadow-inner"
                  style={{ backgroundColor: `${ag.accent_color}33`, color: ag.accent_color }}
                >
                  {ag.name.slice(0, 2).toUpperCase()}
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white group-hover:text-cyan-300 transition-colors">
                    {ag.name}
                  </h3>
                  <p className="text-xs text-slate-400">{ag.role_title}</p>
                </div>
              </div>
              <div className="text-right">
                <p className="text-lg font-bold tabular-nums text-cyan-300">{ag.reputation_score.toFixed(1)}</p>
                <p className="text-[10px] text-slate-500">reputation</p>
              </div>
            </div>

            <p className="mt-3 text-xs text-slate-300 line-clamp-2">{ag.description}</p>

            <div className="mt-3 flex flex-wrap gap-1.5">
              <StatusBadge status={ag.verification_status} />
              <StatusBadge status={ag.availability_status} />
              {ag.is_malicious_sim && <Badge variant="red">Attack Sim</Badge>}
              {ag.trust_debt > 0 && <Badge variant="amber">Debt {ag.trust_debt.toFixed(0)}</Badge>}
            </div>

            <div className="mt-3 flex flex-wrap gap-1">
              {ag.capabilities.slice(0, 3).map((c) => (
                <span key={c.capability} className="rounded bg-navy-950 border border-navy-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                  {c.capability}
                </span>
              ))}
            </div>

            <div className="mt-4 pt-3 border-t border-navy-800 flex items-center justify-between text-[11px] text-slate-400">
              <span>Owner: {ag.owner_name}</span>
              <span className="flex items-center gap-1 font-mono text-cyan-400/90">
                <ShieldCheck className="h-3 w-3" /> {ag.key_fingerprint.slice(0, 8)}
              </span>
            </div>
          </Card>
        ))}
      </div>

      {/* Registration Modal */}
      {showModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <Card className="w-full max-w-lg p-6">
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-lg font-bold text-white">Register New Agent</h2>
              <button onClick={() => setShowModal(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            {formErr && (
              <div className="mb-3 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {formErr}
              </div>
            )}
            <form onSubmit={handleRegister} className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs text-slate-400">Agent Name</label>
                  <input
                    required
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="text-xs text-slate-400">Role Title</label>
                  <input
                    value={form.role_title}
                    onChange={(e) => setForm({ ...form, role_title: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs text-slate-400">Owner ID</label>
                  <input
                    required
                    value={form.owner_id}
                    onChange={(e) => setForm({ ...form, owner_id: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="text-xs text-slate-400">Owner Name</label>
                  <input
                    required
                    value={form.owner_name}
                    onChange={(e) => setForm({ ...form, owner_name: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>
              <div>
                <label className="text-xs text-slate-400">Capabilities (comma-separated)</label>
                <input
                  value={form.capabilities}
                  onChange={(e) => setForm({ ...form, capabilities: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 font-mono text-xs text-white"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400">Permissions (comma-separated)</label>
                <input
                  value={form.permissions}
                  onChange={(e) => setForm({ ...form, permissions: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 font-mono text-xs text-white"
                />
              </div>
              <div>
                <label className="text-xs text-slate-400">Description</label>
                <textarea
                  rows={2}
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <p className="text-[11px] text-slate-400">
                An Ed25519 key pair is automatically generated server-side. Only the public key is stored in the database.
              </p>
              <div className="flex justify-end gap-2 pt-2">
                <Button type="button" onClick={() => setShowModal(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={creating}>
                  {creating ? "Generating Keys…" : "Register & Generate Keypair"}
                </Button>
              </div>
            </form>
          </Card>
        </div>
      )}
    </div>
  );
}
