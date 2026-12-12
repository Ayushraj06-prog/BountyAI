import React from 'react';
import {
  BookOpen,
  Bot,
  Bug,
  ClipboardCheck,
  Cpu,
  FileCode2,
  FileSpreadsheet,
  FolderKanban,
  Globe,
  LayoutDashboard,
  Lock,
  Plus,
  Route,
  Settings,
  ShieldCheck,
} from 'lucide-react';

export type NavSection =
  | 'overview'
  | 'programs'
  | 'scope'
  | 'authorization'
  | 'assets'
  | 'endpoints'
  | 'vulnerabilities'
  | 'ai'
  | 'agents'
  | 'evidence'
  | 'reports'
  | 'audit'
  | 'settings'
  | 'architecture';

interface LayoutProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  onNewProgram: () => void;
  pendingApprovalsCount: number;
  children: React.ReactNode;
}

interface NavItem {
  id: NavSection;
  label: string;
  breadcrumb: string;
  group: 'Governance' | 'Intelligence' | 'Operations';
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', breadcrumb: 'Research Overview', group: 'Governance', icon: LayoutDashboard },
  { id: 'programs', label: 'Program Manager', breadcrumb: 'Programs & Policies', group: 'Governance', icon: FolderKanban },
  { id: 'scope', label: 'Scope Studio', breadcrumb: 'Scope Rules & Exclusions', group: 'Governance', icon: FileCode2 },
  { id: 'authorization', label: 'Auth Inspector', breadcrumb: 'Authorization Engine', group: 'Governance', icon: ShieldCheck },

  { id: 'assets', label: 'Asset Intelligence', breadcrumb: 'Assets & Attack Surface', group: 'Intelligence', icon: Globe },
  { id: 'endpoints', label: 'Endpoints & APIs', breadcrumb: 'Endpoints & API Schemas', group: 'Intelligence', icon: Route },
  { id: 'vulnerabilities', label: 'Vulnerabilities', breadcrumb: 'Vulnerability Management', group: 'Intelligence', icon: Bug },
  { id: 'ai', label: 'AI Research Center', breadcrumb: 'AI Research Analyst', group: 'Intelligence', icon: Bot },

  { id: 'agents', label: 'Agent Control', breadcrumb: 'Multi-Agent Orchestrator', group: 'Operations', icon: Cpu },
  { id: 'evidence', label: 'Evidence & Notes', breadcrumb: 'Evidence Vault & Notes', group: 'Operations', icon: Lock },
  { id: 'reports', label: 'Reports', breadcrumb: 'Vulnerability Reports', group: 'Operations', icon: FileSpreadsheet },
  { id: 'audit', label: 'Approvals & Audit', breadcrumb: 'Approvals & Audit Ledger', group: 'Operations', icon: ClipboardCheck },
  { id: 'settings', label: 'Settings', breadcrumb: 'Platform Configuration', group: 'Operations', icon: Settings },
  { id: 'architecture', label: 'Architecture Plan', breadcrumb: 'Design Review & Roadmap', group: 'Operations', icon: BookOpen },
];

const GROUPS: Array<'Governance' | 'Intelligence' | 'Operations'> = [
  'Governance',
  'Intelligence',
  'Operations',
];

export const Layout: React.FC<LayoutProps> = ({
  activeSection,
  onSelectSection,
  onNewProgram,
  pendingApprovalsCount,
  children,
}) => {
  const currentItem = NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex">
      {/* Fixed Left Sidebar (256px) */}
      <aside className="w-64 shrink-0 bg-white border-r border-slate-200 flex flex-col sticky top-0 h-screen">
        <div className="h-16 px-6 flex items-center border-b border-slate-200 shrink-0">
          <button
            type="button"
            onClick={() => onSelectSection('overview')}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded"
          >
            BountyAI
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary">
          {GROUPS.map((group) => (
            <div key={group} className="space-y-1">
              <p className="px-3 text-xs font-medium text-slate-400">{group}</p>
              {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                const Icon = item.icon;
                const isActive = item.id === activeSection;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onSelectSection(item.id)}
                    className={`w-full flex items-center justify-between px-3 py-2 text-sm font-medium rounded-lg transition-colors duration-150 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                      isActive
                        ? 'bg-slate-100 text-slate-900'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 truncate">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          isActive ? 'text-[#1D4ED8]' : 'text-slate-400'
                        }`}
                      />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.id === 'audit' && pendingApprovalsCount > 0 && (
                      <span className="text-xs font-mono tabular-nums font-semibold text-[#B45309]">
                        {pendingApprovalsCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 shrink-0">
          <p className="font-medium text-slate-700">SQLite WAL · 8 Agents</p>
          <p className="mt-0.5">Non-AI Authorization Gate</p>
        </div>
      </aside>

      {/* Main Content Frame */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-8 flex items-center justify-between gap-8 sticky top-0 z-20">
          <div className="flex items-center gap-2 text-sm text-slate-500 min-w-0">
            <span className="text-slate-400 whitespace-nowrap shrink-0">BountyAI</span>
            <span aria-hidden="true" className="text-slate-300">/</span>
            <span className="text-slate-400 whitespace-nowrap shrink-0">{currentItem.group}</span>
            <span aria-hidden="true" className="text-slate-300">/</span>
            <span className="font-semibold text-slate-900 truncate">{currentItem.breadcrumb}</span>
          </div>

          <button
            type="button"
            onClick={onNewProgram}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#0F172A] hover:bg-[#1E293B] rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
          >
            <Plus className="w-4 h-4" />
            <span>New Program</span>
          </button>
        </header>

        <main className="flex-1 p-8 max-w-[1320px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
};
