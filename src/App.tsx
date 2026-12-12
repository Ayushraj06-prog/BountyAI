import { useCallback, useEffect, useState } from 'react';
import type {
  ApprovalRequest,
  AuditLogEntry,
  FindingRecord,
  OverviewMetrics,
  ProgramSummary,
} from './shared/types.ts';
import { api } from './lib/api.ts';
import { Layout, type NavSection } from './components/Layout.tsx';
import { OverviewPanel } from './components/OverviewPanel.tsx';
import { QuickAuditPanel } from './components/QuickAuditPanel.tsx';
import { UploadGuidePanel } from './components/UploadGuidePanel.tsx';
import { ProgramManagerPanel } from './components/ProgramManagerPanel.tsx';
import { ScopeStudioPanel } from './components/ScopeStudioPanel.tsx';
import { AuthInspectorPanel } from './components/AuthInspectorPanel.tsx';
import { AssetIntelligencePanel } from './components/AssetIntelligencePanel.tsx';
import { EndpointIntelligencePanel } from './components/EndpointIntelligencePanel.tsx';
import { BugHuntingLabPanel } from './components/BugHuntingLabPanel.tsx';
import { VulnerabilityPanel } from './components/VulnerabilityPanel.tsx';
import { AiResearchPanel } from './components/AiResearchPanel.tsx';
import { AgentControlPanel } from './components/AgentControlPanel.tsx';
import { EvidenceNotesPanel } from './components/EvidenceNotesPanel.tsx';
import { ReportsPanel } from './components/ReportsPanel.tsx';
import { AuditApprovalsPanel } from './components/AuditApprovalsPanel.tsx';
import { SettingsPanel } from './components/SettingsPanel.tsx';
import { ArchitectureReviewPanel } from './components/ArchitectureReviewPanel.tsx';
import { HelpAgentDrawer } from './components/HelpAgentDrawer.tsx';
import { CommandSearchModal } from './components/CommandSearchModal.tsx';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [selectedProgramId, setSelectedProgramId] = useState<string | null>(null);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [showCreateProgram, setShowCreateProgram] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [helpInitialPrompt, setHelpInitialPrompt] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);

  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null);
  const [programs, setPrograms] = useState<ProgramSummary[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      setLoadError(null);
      const [overviewData, programList, findingList, approvalList, logList] = await Promise.all([
        api.getOverview(),
        api.listPrograms(),
        api.listFindings(),
        api.listApprovals(),
        api.listAuditLogs({ limit: 100 }),
      ]);
      setMetrics(overviewData);
      setPrograms(programList);
      setFindings(findingList);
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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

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

  const handleOpenAiForFinding = (finding: FindingRecord) => {
    setSelectedProgramId(finding.programId);
    setFocusedFindingId(finding.id);
    setActiveSection('ai');
  };

  const handleOpenReportForFinding = (finding: FindingRecord) => {
    setSelectedProgramId(finding.programId);
    setFocusedFindingId(finding.id);
    setActiveSection('reports');
  };

  const handleOpenHelp = (prompt?: string) => {
    if (prompt) {
      setHelpInitialPrompt(prompt);
    }
    setHelpOpen(true);
  };

  const pendingApprovalsCount = approvals.filter((a) => a.status === 'PENDING').length;
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;

  return (
    <>
      <Layout
        activeSection={activeSection}
        onSelectSection={(sec) => {
          setActiveSection(sec);
          if (sec !== 'programs') setShowCreateProgram(false);
        }}
        onNewProgram={handleNewProgram}
        onOpenHelp={handleOpenHelp}
        onOpenSearch={() => setSearchOpen(true)}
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
          onOpenHelp={handleOpenHelp}
        />
      )}

      {activeSection === 'quick_audit' && (
        <QuickAuditPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
          onNavigate={(sec) => handleNavigate(sec)}
        />
      )}

      {activeSection === 'upload_guide' && (
        <UploadGuidePanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
          onNavigate={handleNavigate}
          onNewProgram={handleNewProgram}
          onOpenHelp={handleOpenHelp}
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

      {activeSection === 'assets' && (
        <AssetIntelligencePanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
        />
      )}

      {activeSection === 'endpoints' && (
        <EndpointIntelligencePanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
        />
      )}

      {activeSection === 'hunting' && (
        <BugHuntingLabPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
          onOpenFindings={() => setActiveSection('vulnerabilities')}
        />
      )}

      {activeSection === 'vulnerabilities' && (
        <VulnerabilityPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
          onOpenAiForFinding={handleOpenAiForFinding}
          onOpenReportForFinding={handleOpenReportForFinding}
        />
      )}

      {activeSection === 'ai' && (
        <AiResearchPanel
          programs={programs}
          findings={findings}
          selectedProgramId={selectedProgramId}
          initialFindingId={focusedFindingId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
        />
      )}

      {activeSection === 'agents' && (
        <AgentControlPanel
          programs={programs}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
        />
      )}

      {activeSection === 'evidence' && (
        <EvidenceNotesPanel
          programs={programs}
          findings={findings}
          selectedProgramId={selectedProgramId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
        />
      )}

      {activeSection === 'reports' && (
        <ReportsPanel
          programs={programs}
          findings={findings}
          selectedProgramId={selectedProgramId}
          initialFindingId={focusedFindingId}
          onSelectProgram={setSelectedProgramId}
          onRefreshGlobal={refreshAll}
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

      {activeSection === 'settings' && (
        <SettingsPanel
          onOpenArchitecture={() => setActiveSection('architecture')}
          onRefreshGlobal={refreshAll}
        />
      )}

      {activeSection === 'architecture' && <ArchitectureReviewPanel />}
      </Layout>

      <CommandSearchModal
        isOpen={searchOpen}
        onClose={() => setSearchOpen(false)}
        onNavigate={handleNavigate}
      />

      <HelpAgentDrawer
        isOpen={helpOpen}
        onClose={() => setHelpOpen(false)}
        currentSection={activeSection}
        activeProgram={activeProgram}
        onNavigate={(section) => handleNavigate(section)}
        initialPrompt={helpInitialPrompt}
        onConsumeInitialPrompt={() => setHelpInitialPrompt(null)}
      />
    </>
  );
}
