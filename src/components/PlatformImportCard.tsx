import React, { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Globe, Search, Upload } from 'lucide-react';
import type {
  BountyPlatformId,
  PlatformCatalogItem,
  PlatformImportResult,
  PlatformSearchResponse,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface PlatformImportCardProps {
  activeProgram?: ProgramSummary | null;
  defaultSyncIntoActive?: boolean;
  onImported: (result: PlatformImportResult) => Promise<void> | void;
  onOpenScopeStudio?: (programId: string) => void;
}

export const PlatformImportCard: React.FC<PlatformImportCardProps> = ({
  activeProgram = null,
  defaultSyncIntoActive = false,
  onImported,
  onOpenScopeStudio,
}) => {
  const [modeTab, setModeTab] = useState<'search' | 'url' | 'export'>('search');

  // Shared import options
  const [syncIntoExisting, setSyncIntoExisting] = useState(
    Boolean(defaultSyncIntoActive && activeProgram),
  );
  const [authorizeImmediately, setAuthorizeImmediately] = useState(false);

  // Live catalog search state
  const [searchPlatform, setSearchPlatform] = useState<'all' | BountyPlatformId>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [bountyOnly, setBountyOnly] = useState(false);
  const [catalog, setCatalog] = useState<PlatformSearchResponse | null>(null);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [catalogError, setCatalogError] = useState<string | null>(null);

  // Direct URL / handle state
  const [urlPlatform, setUrlPlatform] = useState<BountyPlatformId>('hackerone');
  const [handleOrUrl, setHandleOrUrl] = useState('');

  // Export upload state (for private invite-only programs)
  const [exportPlatform, setExportPlatform] = useState<BountyPlatformId>('hackerone');
  const [exportProgramName, setExportProgramName] = useState('');
  const [exportFileName, setExportFileName] = useState('');
  const [exportContent, setExportContent] = useState('');

  // Import execution state
  const [importingKey, setImportingKey] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importResult, setImportResult] = useState<PlatformImportResult | null>(null);

  const runCatalogSearch = async (
    nextQuery = searchQuery,
    nextPlatform = searchPlatform,
    nextBountyOnly = bountyOnly,
  ) => {
    setCatalogLoading(true);
    setCatalogError(null);
    try {
      const data = await api.searchPlatformPrograms({
        platform: nextPlatform,
        q: nextQuery.trim() || undefined,
        bountyOnly: nextBountyOnly,
        limit: 12,
      });
      setCatalog(data);
    } catch (err) {
      setCatalogError(
        err instanceof Error ? err.message : 'Unable to load HackerOne/Bugcrowd catalog',
      );
    } finally {
      setCatalogLoading(false);
    }
  };

  useEffect(() => {
    void runCatalogSearch('', 'all', false);
  }, []);

  const executeImport = async (
    key: string,
    payload: Parameters<typeof api.importPlatformProgram>[0],
  ) => {
    setImportingKey(key);
    setImportError(null);
    try {
      const result = await api.importPlatformProgram({
        ...payload,
        existingProgramId:
          syncIntoExisting && activeProgram ? activeProgram.id : undefined,
        authorizeImmediately,
      });
      setImportResult(result);
      await onImported(result);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Platform import failed');
    } finally {
      setImportingKey(null);
    }
  };

  const handleCatalogItemImport = (item: PlatformCatalogItem) => {
    void executeImport(`${item.platform}:${item.handle}`, {
      mode: 'live',
      platform: item.platform,
      handleOrUrl: item.handle,
    });
  };

  const handleDirectUrlSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!handleOrUrl.trim()) return;
    void executeImport('direct_url', {
      mode: 'live',
      platform: urlPlatform,
      handleOrUrl: handleOrUrl.trim(),
    });
  };

  const handleExportFilePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 500_000) {
      setImportError('Scope export exceeds 500 KB limit.');
      return;
    }
    setImportError(null);
    setExportFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setExportContent(typeof reader.result === 'string' ? reader.result : '');
    };
    reader.readAsText(file);
  };

  const handleExportSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!exportContent.trim()) return;
    void executeImport('export_file', {
      mode: 'export',
      platform: exportPlatform,
      programNameOverride: exportProgramName.trim() || undefined,
      exportFileName: exportFileName || undefined,
      rawExportContent: exportContent,
    });
  };

  return (
    <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-start justify-between gap-4 pb-4 border-b border-slate-200">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-[#1D4ED8] shrink-0" />
            <h2 className="text-base font-semibold text-slate-900">
              ProgramIntelligenceAgent · Direct HackerOne &amp; Bugcrowd Sync
            </h2>
          </div>
          <p className="text-xs text-slate-600">
            Search live public HackerOne &amp; Bugcrowd programs, paste a program URL/handle, or
            upload a private program&apos;s CSV/Burp JSON scope file to import all ALLOW rules,
            exclusions, and policy details automatically.
          </p>
        </div>

        {catalog && (
          <div className="text-xs font-mono tabular-nums text-slate-500 whitespace-nowrap shrink-0">
            {catalog.hackeroneCount} HackerOne · {catalog.bugcrowdCount} Bugcrowd live
          </div>
        )}
      </div>

      {/* Mode Switcher + Target Options */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start">
          <button
            type="button"
            onClick={() => setModeTab('search')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              modeTab === 'search'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Search Live Programs
          </button>
          <button
            type="button"
            onClick={() => setModeTab('url')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              modeTab === 'url'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Paste URL / Handle
          </button>
          <button
            type="button"
            onClick={() => setModeTab('export')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              modeTab === 'export'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Private Export File (CSV / JSON)
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700">
          {activeProgram && (
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={syncIntoExisting}
                onChange={(e) => setSyncIntoExisting(e.target.checked)}
                className="rounded border-slate-300 text-[#1D4ED8]"
              />
              <span>
                Sync into current program (<strong>{activeProgram.name}</strong>)
              </span>
            </label>
          )}
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={authorizeImmediately}
              onChange={(e) => setAuthorizeImmediately(e.target.checked)}
              className="rounded border-slate-300 text-[#1D4ED8]"
            />
            <span>Mark AUTHORIZED (I confirm program rules)</span>
          </label>
        </div>
      </div>

      {/* TAB 1: LIVE CATALOG SEARCH */}
      {modeTab === 'search' && (
        <div className="space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runCatalogSearch();
            }}
            className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search by program name, handle, or domain (e.g. shopify, github, tesla, cloudflare)..."
                className="w-full pl-9 pr-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              />
            </div>

            <select
              aria-label="Filter platform"
              value={searchPlatform}
              onChange={(e) => {
                const next = e.target.value as 'all' | BountyPlatformId;
                setSearchPlatform(next);
                void runCatalogSearch(searchQuery, next, bountyOnly);
              }}
              className="px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
            >
              <option value="all">All Platforms</option>
              <option value="hackerone">HackerOne Only</option>
              <option value="bugcrowd">Bugcrowd Only</option>
            </select>

            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 px-2 whitespace-nowrap cursor-pointer">
              <input
                type="checkbox"
                checked={bountyOnly}
                onChange={(e) => {
                  const next = e.target.checked;
                  setBountyOnly(next);
                  void runCatalogSearch(searchQuery, searchPlatform, next);
                }}
                className="rounded border-slate-300 text-[#1D4ED8]"
              />
              <span>Paid bounties</span>
            </label>

            <button
              type="submit"
              disabled={catalogLoading}
              className="px-4 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 disabled:opacity-50 rounded-lg whitespace-nowrap shrink-0"
            >
              {catalogLoading ? 'Searching...' : 'Search'}
            </button>
          </form>

          {catalogError && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
              {catalogError}
            </div>
          )}

          <div className="overflow-x-auto border border-slate-200 rounded-lg">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4">Program</th>
                  <th className="py-2.5 px-3">Platform</th>
                  <th className="py-2.5 px-3">Scope Summary</th>
                  <th className="py-2.5 px-3">Sample Targets</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {(catalog?.items ?? []).map((item) => {
                  const rowKey = `${item.platform}:${item.handle}`;
                  const busy = importingKey === rowKey;
                  return (
                    <tr key={rowKey} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4">
                        <p className="font-semibold text-slate-900">{item.name}</p>
                        <p className="font-mono text-[11px] text-slate-500">
                          @{item.handle} ·{' '}
                          {item.offersBounties
                            ? item.maxPayout
                              ? `Up to $${item.maxPayout.toLocaleString()}`
                              : 'Paid Bounty'
                            : 'VDP / Recognition'}
                        </p>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-slate-700 font-medium">
                        {item.platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                        <span className="text-[#15803D] font-medium">
                          {item.inScopeCount} in
                        </span>
                        {' · '}
                        <span className="text-[#B91C1C]">{item.outOfScopeCount} out</span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 max-w-[260px] truncate">
                        {item.sampleTargets.length > 0 ? item.sampleTargets.join(', ') : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={importingKey !== null}
                          onClick={() => handleCatalogItemImport(item)}
                          className="px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-md whitespace-nowrap"
                        >
                          {busy ? 'Importing...' : 'Import Scope'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {!catalogLoading && (catalog?.items.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-xs text-slate-500">
                      No public programs matched that search. Try another name, or use the Private
                      Export File tab for invite-only programs.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: PASTE DIRECT URL OR HANDLE */}
      {modeTab === 'url' && (
        <form onSubmit={handleDirectUrlSubmit} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-3">
              <label className="block text-xs font-medium text-slate-700 mb-1">Platform</label>
              <select
                value={urlPlatform}
                onChange={(e) => setUrlPlatform(e.target.value as BountyPlatformId)}
                className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
              >
                <option value="hackerone">HackerOne</option>
                <option value="bugcrowd">Bugcrowd</option>
              </select>
            </div>
            <div className="md:col-span-6">
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Program URL or Handle
              </label>
              <input
                type="text"
                required
                value={handleOrUrl}
                onChange={(e) => setHandleOrUrl(e.target.value)}
                placeholder="https://hackerone.com/shopify or https://bugcrowd.com/engagements/tesla"
                className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              />
            </div>
            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={importingKey !== null || !handleOrUrl.trim()}
                className="w-full px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
              >
                {importingKey === 'direct_url' ? 'Fetching Scope...' : 'Fetch & Import Scope'}
              </button>
            </div>
          </div>
          <p className="text-[11px] text-slate-500">
            Supports public HackerOne &amp; Bugcrowd programs automatically. If you configure
            server-side HackerOne API credentials, private HackerOne handles are fetched directly
            from api.hackerone.com.
          </p>
        </form>
      )}

      {/* TAB 3: PRIVATE PROGRAM EXPORT FILE (CSV / BURP JSON) */}
      {modeTab === 'export' && (
        <form onSubmit={handleExportSubmit} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Platform</label>
              <select
                value={exportPlatform}
                onChange={(e) => setExportPlatform(e.target.value as BountyPlatformId)}
                className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
              >
                <option value="hackerone">HackerOne (CSV or Burp JSON)</option>
                <option value="bugcrowd">Bugcrowd (JSON or CSV)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Program Name (optional)
              </label>
              <input
                type="text"
                value={exportProgramName}
                onChange={(e) => setExportProgramName(e.target.value)}
                placeholder="e.g., Acme Private Bounty"
                className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Upload Scope File (.csv / .json)
              </label>
              <label className="flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 bg-slate-50 hover:bg-slate-100 border border-dashed border-slate-300 rounded-lg cursor-pointer">
                <Upload className="w-3.5 h-3.5 text-[#1D4ED8]" />
                <span className="truncate">
                  {exportFileName ? exportFileName : 'Choose CSV / JSON file'}
                </span>
                <input
                  type="file"
                  accept=".csv,.json,.txt"
                  onChange={handleExportFilePick}
                  className="hidden"
                />
              </label>
            </div>
          </div>

          <textarea
            rows={4}
            value={exportContent}
            onChange={(e) => setExportContent(e.target.value)}
            placeholder="Or paste HackerOne Scope CSV (Download CSV on the Scope tab), HackerOne Burp Scope JSON, or Bugcrowd JSON here..."
            className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-[11px] text-slate-500">
              In HackerOne: open your private program&apos;s <strong>Scope</strong> tab and click{' '}
              <strong>Download CSV</strong> or <strong>Download Burp Configuration</strong>, then
              upload it here.
            </p>
            <button
              type="submit"
              disabled={importingKey !== null || !exportContent.trim()}
              className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
            >
              {importingKey === 'export_file' ? 'Importing File...' : 'Import Scope File'}
            </button>
          </div>
        </form>
      )}

      {/* Import Error */}
      {importError && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
          {importError}
        </div>
      )}

      {/* Import Result Summary */}
      {importResult && (
        <div className="pt-4 border-t border-slate-200 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold text-slate-900">
                  {importResult.program.name} · {importResult.sourceUsed}
                </p>
                <p className="text-slate-600 mt-0.5">{importResult.summary}</p>
              </div>
            </div>

            {onOpenScopeStudio && (
              <button
                type="button"
                onClick={() => onOpenScopeStudio(importResult.program.id)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap shrink-0"
              >
                <span>Inspect Scope Rules</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-4 font-mono tabular-nums text-slate-600">
            <span className="text-[#15803D] font-semibold">
              +{importResult.allowRulesAdded} ALLOW rules
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-[#B91C1C] font-semibold">
              +{importResult.excludeRulesAdded} EXCLUDE rules
            </span>
            <span aria-hidden="true">·</span>
            <span>{importResult.nonNetworkAssetsDocumented.length} non-web assets logged</span>
            <span aria-hidden="true">·</span>
            <span>Status: {importResult.program.authorizationStatus}</span>
            <span aria-hidden="true">·</span>
            <span>Agent task: {importResult.agentTaskId}</span>
          </div>
        </div>
      )}
    </section>
  );
};
