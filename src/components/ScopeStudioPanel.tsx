import React, { useMemo, useState } from 'react';
import { Trash2 } from 'lucide-react';
import type {
  ProgramSummary,
  ScopeRuleAction,
  ScopeRuleType,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';
import { PlatformImportCard } from './PlatformImportCard.tsx';

interface ScopeStudioPanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefresh: () => Promise<void>;
}

export const ScopeStudioPanel: React.FC<ScopeStudioPanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefresh,
}) => {
  const activeProgram =
    programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;

  const [action, setAction] = useState<ScopeRuleAction>('ALLOW');
  const [ruleType, setRuleType] = useState<ScopeRuleType>('WILDCARD_DOMAIN');
  const [pattern, setPattern] = useState('');
  const [notes, setNotes] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [filterAction, setFilterAction] = useState<'ALL' | 'ALLOW' | 'EXCLUDE'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [showPlatformSync, setShowPlatformSync] = useState(false);

  const filteredRules = useMemo(() => {
    const rules = activeProgram?.scopeRules ?? [];
    return rules.filter((r) => {
      if (filterAction !== 'ALL' && r.action !== filterAction) return false;
      if (
        searchQuery.trim() &&
        !r.pattern.toLowerCase().includes(searchQuery.toLowerCase()) &&
        !r.notes.toLowerCase().includes(searchQuery.toLowerCase())
      ) {
        return false;
      }
      return true;
    });
  }, [activeProgram, filterAction, searchQuery]);

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram) return;
    setError(null);
    setSaving(true);
    try {
      await api.addScopeRule(activeProgram.id, {
        action,
        ruleType,
        pattern,
        notes,
      });
      setPattern('');
      setNotes('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save scope rule');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleRule = async (ruleId: string, nextActive: boolean) => {
    if (!activeProgram) return;
    await api.toggleScopeRule(activeProgram.id, ruleId, nextActive);
    await onRefresh();
  };

  const handleDeleteRule = async (ruleId: string) => {
    if (!activeProgram) return;
    await api.deleteScopeRule(activeProgram.id, ruleId);
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Scope Rules &amp; Exclusion Studio
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Define exact domains, strict label-boundary wildcards, URL prefixes, and IP/CIDR blocks.
            Exclusion rules always take precedence over allow rules.
          </p>
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div className="w-full sm:w-64">
            <label className="block text-xs font-medium text-slate-500 mb-1">Target Program</label>
            <select
              value={activeProgram?.id ?? ''}
              onChange={(e) => onSelectProgram(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            >
              {programs.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.authorizationStatus})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={() => setShowPlatformSync((prev) => !prev)}
            className="px-3.5 py-2 text-xs font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-slate-50 rounded-lg whitespace-nowrap shrink-0"
          >
            {showPlatformSync ? 'Hide Platform Sync' : 'Sync from HackerOne / Bugcrowd'}
          </button>
        </div>
      </div>

      {showPlatformSync && (
        <PlatformImportCard
          activeProgram={activeProgram}
          defaultSyncIntoActive
          onImported={async (res) => {
            await onRefresh();
            onSelectProgram(res.program.id);
          }}
        />
      )}

      {activeProgram ? (
        <>
          {/* Add Rule Form */}
          <section className="bg-white border border-slate-200 rounded-lg p-6">
            <h2 className="text-sm font-semibold text-slate-900 mb-4">Add Scope Rule</h2>
            <form onSubmit={handleAddRule} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-600 mb-1">Action</label>
                <select
                  value={action}
                  onChange={(e) => setAction(e.target.value as ScopeRuleAction)}
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
                >
                  <option value="ALLOW">ALLOW</option>
                  <option value="EXCLUDE">EXCLUDE</option>
                </select>
              </div>

              <div className="md:col-span-3">
                <label className="block text-xs font-medium text-slate-600 mb-1">Matcher Type</label>
                <select
                  value={ruleType}
                  onChange={(e) => setRuleType(e.target.value as ScopeRuleType)}
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
                >
                  <option value="WILDCARD_DOMAIN">Wildcard Domain (*.example.com)</option>
                  <option value="DOMAIN">Exact Domain (example.com)</option>
                  <option value="API_HOST">API Host (api.example.com)</option>
                  <option value="URL_PREFIX">URL Prefix (https://.../v2/)</option>
                  <option value="IP_CIDR">IP / CIDR Block (198.51.100.0/24)</option>
                </select>
              </div>

              <div className="md:col-span-3">
                <label className="block text-xs font-medium text-slate-600 mb-1">Pattern</label>
                <input
                  type="text"
                  required
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder={
                    ruleType === 'WILDCARD_DOMAIN'
                      ? '*.example.com'
                      : ruleType === 'URL_PREFIX'
                        ? 'https://api.example.com/v2/'
                        : ruleType === 'IP_CIDR'
                          ? '198.51.100.0/24'
                          : 'app.example.com'
                  }
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>

              <div className="md:col-span-3">
                <label className="block text-xs font-medium text-slate-600 mb-1">Justification / Notes</label>
                <input
                  type="text"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Optional scope rationale"
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>

              <div className="md:col-span-1">
                <button
                  type="submit"
                  disabled={saving}
                  className="w-full px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
                >
                  Add
                </button>
              </div>
            </form>
            {error && <p className="mt-3 text-xs text-[#B91C1C]">{error}</p>}
          </section>

          {/* Rules Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start">
                {(['ALL', 'ALLOW', 'EXCLUDE'] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setFilterAction(tab)}
                    className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      filterAction === tab
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab === 'ALL' ? 'All Rules' : tab === 'ALLOW' ? 'Allowlist' : 'Exclusions'}
                  </button>
                ))}
              </div>

              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by pattern or note..."
                className="w-full sm:w-64 px-3 py-1.5 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              />
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                    <th className="py-2.5 px-6">Action</th>
                    <th className="py-2.5 px-4">Type</th>
                    <th className="py-2.5 px-4">Normalized Pattern</th>
                    <th className="py-2.5 px-4">Notes</th>
                    <th className="py-2.5 px-4">State</th>
                    <th className="py-2.5 px-6 text-right">Manage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {filteredRules.map((rule) => (
                    <tr key={rule.id} className="hover:bg-slate-50/70">
                      <td
                        className={`py-3 px-6 font-semibold whitespace-nowrap ${
                          rule.action === 'EXCLUDE' ? 'text-[#B91C1C]' : 'text-[#15803D]'
                        }`}
                      >
                        {rule.action === 'EXCLUDE' ? 'Exclude (Precedence)' : 'Allow'}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                        {rule.ruleType}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-900">
                        {rule.normalizedPattern}
                      </td>
                      <td className="py-3 px-4 text-slate-600 max-w-[260px] truncate">
                        {rule.notes || '—'}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleToggleRule(rule.id, !rule.isActive)}
                          className={`text-xs font-medium underline-offset-2 hover:underline ${
                            rule.isActive ? 'text-slate-800' : 'text-slate-400'
                          }`}
                        >
                          {rule.isActive ? 'Active' : 'Disabled'}
                        </button>
                      </td>
                      <td className="py-3 px-6 text-right">
                        <button
                          type="button"
                          onClick={() => handleDeleteRule(rule.id)}
                          aria-label={`Delete rule ${rule.pattern}`}
                          className="p-1 text-slate-400 hover:text-[#B91C1C] rounded"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {filteredRules.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-sm text-slate-500">
                        No scope rules match the current filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500">
          Create a program first to configure allowlists and exclusion rules.
        </div>
      )}
    </div>
  );
};
