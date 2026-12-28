import React, { useState } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  Bot,
  GitFork,
  KeyRound,
  LayoutDashboard,
  Lock,
  Menu,
  Network,
  OctagonAlert,
  Play,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Swords,
  Unlock,
  Workflow,
  X,
} from "lucide-react";
import { api, clearOperatorToken, getOperatorToken, setOperatorToken } from "@/lib/api";
import type { SystemState } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge, Button } from "@/components/ui/primitives";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/network", label: "Agent Network", icon: Network },
  { to: "/agents", label: "Agent Directory", icon: Bot },
  { to: "/workspace", label: "Collaboration", icon: Workflow },
  { to: "/trust", label: "Trust Center", icon: Shield },
  { to: "/attacks", label: "Attack Lab", icon: Swords },
  { to: "/evidence", label: "Evidence Explorer", icon: GitFork },
  { to: "/control", label: "Control Center", icon: SlidersHorizontal },
];

export function Layout({
  children,
  systemState,
  wsConnected,
  onSystemChanged,
}: {
  children: React.ReactNode;
  systemState: SystemState | null;
  wsConnected: boolean;
  onSystemChanged: () => void;
}) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [headerErr, setHeaderErr] = useState<string | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [authErr, setAuthErr] = useState<string | null>(null);
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getOperatorToken()));

  const toggleEmergencyStop = async () => {
    setBusy(true);
    setHeaderErr(null);
    try {
      if (systemState?.emergency_stopped) {
        await api.resumeSystem();
      } else {
        await api.emergencyStop("Emergency stop triggered from global SOC header.");
      }
      onSystemChanged();
    } catch (e: any) {
      setHeaderErr(e.message);
      if (e.message.toLowerCase().includes("operator")) {
        setAuthModalOpen(true);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthErr(null);
    setOperatorToken(tokenInput);
    try {
      await api.verifyOperatorToken();
      setHasToken(true);
      setTokenInput("");
      setAuthModalOpen(false);
      setHeaderErr(null);
    } catch (err: any) {
      clearOperatorToken();
      setHasToken(false);
      setAuthErr(err.message);
    }
  };

  const stopped = Boolean(systemState?.emergency_stopped);

  return (
    <div className="min-h-screen flex bg-obsidian text-slate-100">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 w-64 border-r border-navy-800 bg-navy-950/95 backdrop-blur-md transition-transform lg:translate-x-0 lg:static flex flex-col",
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-navy-800">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-glow">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <div>
              <p className="text-sm font-bold tracking-tight text-white">AgentNexus AI</p>
              <p className="text-[10px] text-cyan-400/90 font-medium">Trust-First Agent Network</p>
            </div>
          </div>
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all",
                  isActive
                    ? "bg-gradient-to-r from-cyan-500/15 to-blue-500/10 text-cyan-300 border border-cyan-500/25 shadow-sm"
                    : "text-slate-400 hover:text-slate-100 hover:bg-navy-900 border border-transparent"
                )
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-navy-800 p-4 space-y-2 text-[11px] text-slate-400">
          <div className="flex items-center justify-between">
            <span>AI Runtime</span>
            <Badge variant={systemState?.ai_mode === "gemini" ? "cyan" : "slate"}>
              {systemState?.ai_mode === "gemini" ? "Gemini Live" : "Local Mode"}
            </Badge>
          </div>
          <div className="flex items-center justify-between">
            <span>Live Stream</span>
            <span className="inline-flex items-center gap-1.5">
              <span
                className={cn(
                  "h-2 w-2 rounded-full",
                  wsConnected ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                )}
              />
              {wsConnected ? "Connected" : "Polling"}
            </span>
          </div>
          <p className="pt-1 text-[10px] text-slate-500">
            Dumroo Hackathon 2026 • Synthetic data only
          </p>
        </div>
      </aside>

      {/* Main content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header className="sticky top-0 z-20 flex items-center justify-between gap-3 border-b border-navy-800 bg-obsidian/85 px-4 sm:px-6 py-3 backdrop-blur-md">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400">
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
              <span>Where AI agents connect, collaborate and earn trust.</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <Button
              size="sm"
              variant={hasToken ? "secondary" : "ghost"}
              onClick={() => setAuthModalOpen(true)}
              title="Set X-Operator-Token for privileged human controls"
            >
              {hasToken ? (
                <>
                  <Unlock className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="hidden md:inline">Operator Unlocked</span>
                </>
              ) : (
                <>
                  <Lock className="h-3.5 w-3.5 text-amber-400" />
                  <span className="hidden md:inline">Operator Auth</span>
                </>
              )}
            </Button>
            {stopped ? (
              <Badge variant="red" className="animate-pulse">
                <ShieldAlert className="h-3 w-3" /> EMERGENCY STOPPED
              </Badge>
            ) : (
              <Badge variant="emerald">Network Active</Badge>
            )}
            <Button
              size="sm"
              variant={stopped ? "emerald" : "danger"}
              disabled={busy}
              onClick={toggleEmergencyStop}
            >
              {stopped ? (
                <>
                  <Play className="h-3.5 w-3.5" /> Resume System
                </>
              ) : (
                <>
                  <OctagonAlert className="h-3.5 w-3.5" /> Emergency Stop
                </>
              )}
            </Button>
          </div>
        </header>

        {headerErr && (
          <div className="border-b border-amber-500/40 bg-amber-950/50 px-6 py-2 text-xs text-amber-200 flex items-center justify-between">
            <span>{headerErr}</span>
            <button onClick={() => setHeaderErr(null)} className="text-amber-300 hover:text-white">
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {stopped && (
          <div className="border-b border-red-500/40 bg-red-950/60 px-6 py-2.5 text-xs text-red-200 flex items-center justify-between gap-3">
            <span>
              <strong>GLOBAL EMERGENCY STOP ACTIVE:</strong> {systemState?.stopped_reason || "Operator intervention."} New
              tasks and agent actions are blocked until explicitly resumed.
            </span>
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>

      {authModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-navy-700 bg-navy-900 p-6 shadow-2xl">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-cyan-400" /> Operator Authentication
              </h3>
              <button onClick={() => setAuthModalOpen(false)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-xs text-slate-300 mb-3">
              Enter the configured <code className="text-cyan-300">OPERATOR_API_TOKEN</code> (stored in sessionStorage only) to authorize emergency stop, suspension, permissions, approvals, and attack reset.
            </p>
            {authErr && (
              <div className="mb-3 rounded-lg border border-red-500/30 bg-red-950/40 px-3 py-2 text-xs text-red-300">
                {authErr}
              </div>
            )}
            <form onSubmit={handleSaveToken} className="space-y-3">
              <input
                type="password"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Paste operator token…"
                className="w-full rounded-lg border border-navy-700 bg-navy-950 px-3 py-2 text-sm text-white font-mono"
                required
              />
              <div className="flex items-center justify-between gap-2 pt-1">
                {hasToken ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      clearOperatorToken();
                      setHasToken(false);
                      setAuthModalOpen(false);
                    }}
                  >
                    Lock Session
                  </Button>
                ) : (
                  <span />
                )}
                <div className="flex gap-2">
                  <Button type="button" size="sm" onClick={() => setAuthModalOpen(false)}>
                    Cancel
                  </Button>
                  <Button type="submit" size="sm" variant="primary">
                    Verify & Unlock
                  </Button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
