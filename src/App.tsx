import { useCallback, useEffect, useState } from 'react';
import type {
  ApprovalRequest,
  AuditLogEntry,
  OverviewMetrics,
  ProgramSummary,
} from './shared/types.ts';
import { api } from './lib/api.ts';
import { Layout, type NavSection } from './components/Layout.tsx';
import { OverviewPanel } from './components/OverviewPanel.tsx';
import { ProgramManagerPanel } from './components/ProgramManagerPanel.tsx';
import { ScopeStudioPanel } from './components/ScopeStudioPanel.tsx';
import { AuthInspectorPanel } from './components/AuthInspectorPanel.tsx';
import { AuditApprovalsPanel } from './components/AuditApprovalsPanel.tsx';
import { ArchitectureReviewPanel } from './components/ArchitectureReviewPanel.tsx';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [selectedProgramId, setSelectedProgramId] = useState<string | null>(null);
  const [showCreateProgram, setShowCreateProgram] = useState(false);

  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null);
  const [programs, setPrograms] = useState<ProgramSummary[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      setLoadError(null);
      const [overviewData, programList, approvalList, logList] = await Promise.all([
        api.getOverview(),
        api.listPrograms(),
        api.listApprovals(),
        api.listAuditLogs({ limit: 100 }),
      ]);
      setMetrics(overviewData);
      setPrograms(programList);
      setApprovals(approvalList);
      setAuditLogs(logList);
      setSelectedProgramId((prev) =>
        prev && programList.some((p) => p.id === prev) ? prev : (programList[0]?.id ?? null),
      );
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load workspace data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleNavigate = (section: NavSection, programId?: string) => {
    if (programId) {
      setSelectedProgramId(programId);
    }
    setActiveSection(section);
  };

  const handleNewProgram = () => {
    setActiveSection('programs');
    setShowCreateProgram(true);
  };

  const pendingApprovalsCount = approvals.filter((a) => a.status === 'PENDING').length;

  return (
    <Layout
      activeSection={activeSection}
      onSelectSection={(sec) => {
        setActiveSection(sec);
        if (sec !== 'programs') setShowCreateProgram(false);
      }}
      onNewProgram={handleNewProgram}
      pendingApprovalsCount={pendingApprovalsCount}
    >
      {loadError && (
        <div className="mb-6 p-4 bg-white border border-red-200 rounded-lg flex items-center justify-between gap-4">
          <p className="text-xs text-[#B91C1C] font-medium">{loadError}</p>
          <button
            type="button"
            onClick={() => void refreshAll()}
            className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
          >
            Retry
          </button>
        </div>
      )}

      {activeSection === 'overview' && (
        <OverviewPanel
          metrics={metrics}
          programs={programs}
          recentLogs={auditLogs}
          loading={loading}
          onNavigate={handleNavigate}
        />
      )}

      {activeSection === 'programs' && (
        <ProgramManagerPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefresh={refreshAll}
          showCreateModal={showCreateProgram}
          onCloseCreateModal={() => setShowCreateProgram(false)}
          onOpenScopeStudio={(id) => handleNavigate('scope', id)}
        />
      )}

      {activeSection === 'scope' && (
        <ScopeStudioPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefresh={refreshAll}
        />
      )}

      {activeSection === 'authorization' && (
        <AuthInspectorPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefresh={refreshAll}
        />
      )}

      {activeSection === 'audit' && (
        <AuditApprovalsPanel
          programs={programs}
          approvals={approvals}
          auditLogs={auditLogs}
          onRefresh={refreshAll}
        />
      )}

      {activeSection === 'architecture' && <ArchitectureReviewPanel />}
    </Layout>
  );
}
