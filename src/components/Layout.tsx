import React from 'react';
import {
  BookOpen,
  ClipboardCheck,
  FileCode2,
  FolderKanban,
  LayoutDashboard,
  Plus,
  ShieldCheck,
} from 'lucide-react';

export type NavSection =
  | 'overview'
  | 'programs'
  | 'scope'
  | 'authorization'
  | 'audit'
  | 'architecture';

interface LayoutProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  onNewProgram: () => void;
  pendingApprovalsCount: number;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  breadcrumb: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Overview', breadcrumb: 'Control Plane', icon: LayoutDashboard },
  { id: 'programs', label: 'Program Manager', breadcrumb: 'Programs & Policies', icon: FolderKanban },
  { id: 'scope', label: 'Scope Studio', breadcrumb: 'Scope Rules & Exclusions', icon: FileCode2 },
  { id: 'authorization', label: 'Auth Inspector', breadcrumb: 'Authorization Engine', icon: ShieldCheck },
  { id: 'audit', label: 'Approvals & Audit', breadcrumb: 'Governance & Audit Trail', icon: ClipboardCheck },
  { id: 'architecture', label: 'Architecture Plan', breadcrumb: 'Design Review & Roadmap', icon: BookOpen },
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
      {/* Left Sidebar Navigation (256px) */}
      <aside className="w-64 shrink-0 bg-white border-r border-slate-200 flex flex-col justify-between sticky top-0 h-screen">
        <div>
          <div className="h-16 px-6 flex items-center border-b border-slate-200">
            <button
              type="button"
              onClick={() => onSelectSection('overview')}
              className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded"
            >
              BountyAI
            </button>
          </div>

          <nav className="p-3 space-y-1" aria-label="Primary">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = item.id === activeSection;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectSection(item.id)}
                  className={`w-full flex items-center justify-between px-3 py-2.5 text-sm font-medium rounded-lg transition-colors duration-150 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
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
                    <span className="text-xs font-mono tabular-nums font-semibold text-amber-700">
                      {pendingApprovalsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">Phase 1 Foundation</p>
          <p>SQLite WAL · Non-AI Auth Gate</p>
        </div>
      </aside>

      {/* Main Content Frame */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb trail left, single primary CTA right */}
        <header className="h-16 bg-white border-b border-slate-200 px-8 flex items-center justify-between gap-8 sticky top-0 z-20">
          <div className="flex items-center gap-2 text-sm text-slate-500 min-w-0">
            <span className="text-slate-400 whitespace-nowrap shrink-0">Workspace</span>
            <span aria-hidden="true" className="text-slate-300">
              /
            </span>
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

        <main className="flex-1 p-8 max-w-[1280px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
};
