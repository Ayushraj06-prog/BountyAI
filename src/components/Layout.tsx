import React, { useState } from 'react';
import {
  BookOpen,
  Bot,
  Bug,
  ClipboardCheck,
  Cpu,
  Crosshair,
  FileCode2,
  FileSpreadsheet,
  FolderKanban,
  Globe,
  HelpCircle,
  LayoutDashboard,
  Lock,
  Plus,
  Route,
  Search,
  Settings,
  ShieldCheck,
  Upload,
  X,
  Zap,
} from 'lucide-react';
import { PAGE_HELP_CONTENT } from './HelpAgentDrawer.tsx';

export type NavSection =
  | 'overview'
  | 'quick_audit'
  | 'upload_guide'
  | 'programs'
  | 'scope'
  | 'authorization'
  | 'assets'
  | 'endpoints'
  | 'hunting'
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
  onOpenHelp: (prompt?: string) => void;
  onOpenSearch: () => void;
  pendingApprovalsCount: number;
  children: React.ReactNode;
}

interface NavItem {
  id: NavSection;
  label: string;
  breadcrumb: string;
  group: 'Governance' | 'Intelligence' | 'Operations';
  essential: boolean;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', breadcrumb: 'Research Overview', group: 'Governance', essential: true, icon: LayoutDashboard },
  { id: 'quick_audit', label: 'Quick Audit', breadcrumb: 'One-Click Audit & Auto-Triage', group: 'Governance', essential: true, icon: Zap },
  { id: 'upload_guide', label: 'Playbook & Guide', breadcrumb: "Beginner's Playbook & Upload Guide", group: 'Governance', essential: true, icon: Upload },
  { id: 'programs', label: 'Program Manager', breadcrumb: 'Programs & Policies', group: 'Governance', essential: true, icon: FolderKanban },
  { id: 'scope', label: 'Scope Studio', breadcrumb: 'Scope Rules & Exclusions', group: 'Governance', essential: true, icon: FileCode2 },
  { id: 'authorization', label: 'Auth Inspector', breadcrumb: 'Authorization Engine', group: 'Governance', essential: false, icon: ShieldCheck },

  { id: 'assets', label: 'Asset Intelligence', breadcrumb: 'Assets & Attack Surface', group: 'Intelligence', essential: false, icon: Globe },
  { id: 'endpoints', label: 'Endpoints & APIs', breadcrumb: 'Endpoints & API Schemas', group: 'Intelligence', essential: true, icon: Route },
  { id: 'hunting', label: 'Bug Hunting Lab', breadcrumb: 'Deep Bug-Hunting Workbench', group: 'Intelligence', essential: true, icon: Crosshair },
  { id: 'vulnerabilities', label: 'Vulnerabilities', breadcrumb: 'Vulnerability Management', group: 'Intelligence', essential: true, icon: Bug },
  { id: 'ai', label: 'AI Research Center', breadcrumb: 'AI Research Analyst', group: 'Intelligence', essential: true, icon: Bot },

  { id: 'agents', label: 'Agent Control', breadcrumb: 'Multi-Agent Orchestrator', group: 'Operations', essential: false, icon: Cpu },
  { id: 'evidence', label: 'Evidence & Notes', breadcrumb: 'Evidence Vault & Notes', group: 'Operations', essential: false, icon: Lock },
  { id: 'reports', label: 'Reports', breadcrumb: 'Vulnerability Reports', group: 'Operations', essential: true, icon: FileSpreadsheet },
  { id: 'audit', label: 'Approvals & Audit', breadcrumb: 'Approvals & Audit Ledger', group: 'Operations', essential: false, icon: ClipboardCheck },
  { id: 'settings', label: 'Settings', breadcrumb: 'Platform Configuration', group: 'Operations', essential: false, icon: Settings },
  { id: 'architecture', label: 'Architecture Plan', breadcrumb: 'Design Review & Roadmap', group: 'Operations', essential: false, icon: BookOpen },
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
  onOpenHelp,
  onOpenSearch,
  pendingApprovalsCount,
  children,
}) => {
  const [simpleMode, setSimpleMode] = useState(false);
  const [showPageTips, setShowPageTips] = useState(true);

  const currentItem = NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];
  const pageHelp = PAGE_HELP_CONTENT[activeSection] ?? PAGE_HELP_CONTENT.overview;

  const visibleItems = simpleMode
    ? NAV_ITEMS.filter((item) => item.essential || item.id === activeSection)
    : NAV_ITEMS;

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex">
      {/* Fixed Left Sidebar (256px) */}
      <aside className="w-64 shrink-0 bg-white border-r border-slate-200 flex flex-col sticky top-0 h-screen">
        <div className="h-16 px-6 flex items-center justify-between border-b border-slate-200 shrink-0">
          <button
            type="button"
            onClick={() => onSelectSection('overview')}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded"
          >
            BountyAI
          </button>

          <button
            type="button"
            onClick={() => setSimpleMode((prev) => !prev)}
            className="text-[11px] font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
            title="Switch between Simple mode (core tools) and All Tools"
          >
            {simpleMode ? 'Show All' : 'Simple View'}
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary">
          {GROUPS.map((group) => {
            const groupItems = visibleItems.filter((item) => item.group === group);
            if (groupItems.length === 0) return null;
            return (
              <div key={group} className="space-y-1">
                <p className="px-3 text-xs font-medium text-slate-400">{group}</p>
                {groupItems.map((item) => {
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
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 space-y-2 shrink-0">
          <button
            type="button"
            onClick={() => onOpenHelp()}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors"
          >
            <HelpCircle className="w-4 h-4 shrink-0" />
            <span>Stuck? Ask Help Agent</span>
          </button>
          <p className="text-[11px] text-slate-500 text-center">
            SQLite WAL · Non-AI Auth Gate
          </p>
        </div>
      </aside>

      {/* Main Content Frame */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-8 flex items-center justify-between gap-6 sticky top-0 z-20">
          <div className="flex items-center gap-2 text-sm text-slate-500 min-w-0">
            <span className="text-slate-400 whitespace-nowrap shrink-0">BountyAI</span>
            <span aria-hidden="true" className="text-slate-300">/</span>
            <span className="text-slate-400 whitespace-nowrap shrink-0">{currentItem.group}</span>
            <span aria-hidden="true" className="text-slate-300">/</span>
            <span className="font-semibold text-slate-900 truncate">{currentItem.breadcrumb}</span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenSearch}
              className="inline-flex items-center gap-2 px-3 py-2 text-sm text-slate-600 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
              title="Search across all programs, scope, assets, endpoints, and findings (Ctrl+K / Cmd+K)"
            >
              <Search className="w-4 h-4 text-slate-400" />
              <span>Search</span>
              <span className="text-[11px] font-mono text-slate-400 ml-1">⌘K</span>
            </button>

            <button
              type="button"
              onClick={() => onOpenHelp()}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white hover:bg-slate-50 border border-slate-200 rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
            >
              <HelpCircle className="w-4 h-4 text-[#1D4ED8]" />
              <span>Help Agent</span>
            </button>

            <button
              type="button"
              onClick={onNewProgram}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#0F172A] hover:bg-[#1E293B] rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
            >
              <Plus className="w-4 h-4" />
              <span>New Program</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-8 max-w-[1320px] w-full mx-auto space-y-6">
          {/* Plain-English Contextual Helper Strip */}
          {showPageTips && activeSection !== 'overview' && (
            <div className="px-4 py-3 bg-white border border-slate-200 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
              <p className="text-slate-600">
                <span className="font-semibold text-slate-900">What this page does: </span>
                {pageHelp.simpleTip}
              </p>
              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  onClick={() =>
                    onOpenHelp(`How do I use the ${pageHelp.title} page step by step?`)
                  }
                  className="font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
                >
                  Ask Help Agent
                </button>
                <button
                  type="button"
                  onClick={() => setShowPageTips(false)}
                  aria-label="Hide page tips"
                  className="text-slate-400 hover:text-slate-600"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {children}
        </main>
      </div>
    </div>
  );
};
