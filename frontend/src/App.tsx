import React, { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { api } from "@/lib/api";
import type { SystemState } from "@/lib/types";
import { useLiveEvents } from "@/hooks/useLiveEvents";
import { Layout } from "@/components/Layout";
import { AgentPassportDrawer } from "@/components/AgentPassportDrawer";

// Route-level code splitting for faster initial load
const OverviewPage = lazy(() => import("@/pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const AgentNetworkPage = lazy(() => import("@/pages/AgentNetworkPage").then((m) => ({ default: m.AgentNetworkPage })));
const AgentDirectoryPage = lazy(() => import("@/pages/AgentDirectoryPage").then((m) => ({ default: m.AgentDirectoryPage })));
const WorkspacePage = lazy(() => import("@/pages/WorkspacePage").then((m) => ({ default: m.WorkspacePage })));
const TrustCenterPage = lazy(() => import("@/pages/TrustCenterPage").then((m) => ({ default: m.TrustCenterPage })));
const AttackLabPage = lazy(() => import("@/pages/AttackLabPage").then((m) => ({ default: m.AttackLabPage })));
const EvidenceExplorerPage = lazy(() => import("@/pages/EvidenceExplorerPage").then((m) => ({ default: m.EvidenceExplorerPage })));
const ControlCenterPage = lazy(() => import("@/pages/ControlCenterPage").then((m) => ({ default: m.ControlCenterPage })));

function PageLoader() {
  return <div className="py-16 text-center text-sm text-slate-400">Loading view…</div>;
}

export default function App() {
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [systemState, setSystemState] = useState<SystemState | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);

  const bumpRefresh = useCallback(() => {
    setRefreshKey((k) => k + 1);
    api.getSystemState().then(setSystemState).catch(() => {});
  }, []);

  useEffect(() => {
    api.getSystemState().then(setSystemState).catch(() => {});
  }, [refreshKey]);

  const { connected } = useLiveEvents(
    useCallback(() => {
      bumpRefresh();
    }, [bumpRefresh])
  );

  return (
    <BrowserRouter>
      <Layout systemState={systemState} wsConnected={connected} onSystemChanged={bumpRefresh}>
        <Suspense fallback={<PageLoader />}>
          <Routes>
            <Route path="/" element={<OverviewPage onSelectAgent={setSelectedAgentId} refreshKey={refreshKey} />} />
            <Route path="/network" element={<AgentNetworkPage onSelectAgent={setSelectedAgentId} refreshKey={refreshKey} />} />
            <Route path="/agents" element={<AgentDirectoryPage onSelectAgent={setSelectedAgentId} refreshKey={refreshKey} />} />
            <Route path="/workspace" element={<WorkspacePage onSelectAgent={setSelectedAgentId} refreshKey={refreshKey} />} />
            <Route path="/trust" element={<TrustCenterPage onSelectAgent={setSelectedAgentId} refreshKey={refreshKey} />} />
            <Route path="/attacks" element={<AttackLabPage onChanged={bumpRefresh} refreshKey={refreshKey} />} />
            <Route path="/evidence" element={<EvidenceExplorerPage refreshKey={refreshKey} />} />
            <Route path="/control" element={<ControlCenterPage onChanged={bumpRefresh} onSelectAgent={setSelectedAgentId} refreshKey={refreshKey} />} />
          </Routes>
        </Suspense>
      </Layout>

      <AgentPassportDrawer
        agentId={selectedAgentId}
        onClose={() => setSelectedAgentId(null)}
        onUpdated={bumpRefresh}
      />
    </BrowserRouter>
  );
}
