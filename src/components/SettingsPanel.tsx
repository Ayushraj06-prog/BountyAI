import React, { useEffect, useRef, useState } from 'react';
import type {
  PlatformSettings,
  WorkspaceBackupPayload,
  WorkspaceRestoreResult,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface SettingsPanelProps {
  onOpenArchitecture: () => void;
  onRefreshGlobal: () => Promise<void>;
}

export const SettingsPanel: React.FC<SettingsPanelProps> = ({
  onOpenArchitecture,
  onRefreshGlobal,
}) => {
  const [settings, setSettings] = useState<PlatformSettings | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Backup & Restore state
  const [exporting, setExporting] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [backupNotice, setBackupNotice] = useState<string | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [restoreSummary, setRestoreSummary] = useState<WorkspaceRestoreResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    api
      .getSettings()
      .then(setSettings)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load settings'));
  }, []);

  const handleExportBackup = async () => {
    setExporting(true);
    setBackupError(null);
    setBackupNotice(null);
    try {
      const backup = await api.exportWorkspaceBackup();
      const json = JSON.stringify(backup, null, 2);
      const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const dateStr = new Date().toISOString().slice(0, 10);
      const link = document.createElement('a');
      link.href = url;
      link.download = `bountyai-backup-${dateStr}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setBackupNotice(
        `Exported verified backup (${backup.counts.programs} programs, ${backup.counts.scopeRules} scope rules, ${backup.counts.assets} assets, ${backup.counts.endpoints} endpoints, ${backup.counts.findings} findings, ${backup.counts.submissions} submissions). SHA-256: ${backup.sha256.slice(0, 16)}...`,
      );
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : 'Failed to export workspace backup');
    } finally {
      setExporting(false);
    }
  };

  const handleRestoreFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setRestoring(true);
    setBackupError(null);
    setBackupNotice(null);
    setRestoreSummary(null);
    try {
      const raw = await file.text();
      const parsed = JSON.parse(raw) as WorkspaceBackupPayload;
      const result = await api.restoreWorkspaceBackup(parsed);
      setRestoreSummary(result);
      await onRefreshGlobal();
    } catch (err) {
      setBackupError(
        err instanceof Error
          ? err.message
          : 'Could not restore backup. Ensure you selected an unmodified BountyAI backup JSON.',
      );
    } finally {
      setRestoring(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Platform Configuration &amp; Safeguards
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Runtime status for server-side AI backends, authorization defaults, data storage,
            security invariants, and verified JSON workspace backups.
          </p>
        </div>

        <button
          type="button"
          onClick={onOpenArchitecture}
          className="px-4 py-2 text-xs font-medium text-slate-700 bg-white hover:bg-slate-50 border border-slate-200 rounded-lg whitespace-nowrap"
        >
          View Architecture Plan
        </button>
      </div>

      {error && (
        <div className="p-4 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      {settings ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900">AI Model Backends</h2>
            <dl className="divide-y divide-slate-100 text-xs">
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Cloud AI Provider</dt>
                <dd className="font-mono font-medium text-slate-900">{settings.cloudProvider}</dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Default Cloud Model</dt>
                <dd className="font-mono text-slate-900">{settings.cloudModel}</dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Server-Side Secret Status</dt>
                <dd
                  className={`font-mono font-semibold ${
                    settings.cloudConfigured ? 'text-[#15803D]' : 'text-[#B45309]'
                  }`}
                >
                  {settings.cloudConfigured
                    ? 'CONFIGURED (Server Environment)'
                    : 'NOT SET (Configure GEMINI_API_KEY in Secrets)'}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Local Ollama Endpoint (Loopback Only)</dt>
                <dd className="font-mono text-slate-900">{settings.ollamaBaseUrl}</dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Default Local Model</dt>
                <dd className="font-mono text-slate-900">{settings.ollamaDefaultModel}</dd>
              </div>
            </dl>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900">
              Authorization, Storage &amp; Safety Invariants
            </h2>
            <dl className="divide-y divide-slate-100 text-xs">
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Default Rate Limit</dt>
                <dd className="font-mono tabular-nums text-slate-900">
                  {settings.defaultRateLimitPerMin} req/min
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Default Request Budget</dt>
                <dd className="font-mono tabular-nums text-slate-900">
                  {settings.defaultRequestBudget} requests
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Pre-Dispatch Credential Redaction</dt>
                <dd className="font-mono font-semibold text-[#15803D]">
                  {settings.redactionEnforced ? 'ENFORCED' : 'DISABLED'}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Prompt-Injection Data Fencing</dt>
                <dd className="font-mono font-semibold text-[#15803D]">
                  {settings.promptInjectionGuard ? 'ENFORCED' : 'DISABLED'}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500">Embedded Database (WAL Mode)</dt>
                <dd
                  className="font-mono text-slate-700 truncate max-w-[240px]"
                  title={settings.dbPath}
                >
                  {settings.dbPath}
                </dd>
              </div>
            </dl>
          </section>
        </div>
      ) : (
        <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-500">
          Loading platform settings...
        </div>
      )}

      {/* Workspace Backup & Verified Restore */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Workspace Backup &amp; Verified Restore
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Export all programs, scope rules, assets, endpoints, findings, research notes, and
              bounty submissions into a single SHA-256 verified JSON file. Restoring merges missing
              records safely without overwriting existing data.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              disabled={exporting}
              onClick={() => void handleExportBackup()}
              className="px-4 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md disabled:opacity-50 whitespace-nowrap"
            >
              {exporting ? 'Exporting...' : 'Download JSON Backup'}
            </button>
            <label className="px-4 py-2 text-xs font-medium text-slate-700 bg-white hover:bg-slate-50 border border-slate-300 rounded-md cursor-pointer whitespace-nowrap">
              {restoring ? 'Restoring...' : 'Restore From Backup (.json)'}
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,application/json"
                disabled={restoring}
                onChange={(e) => void handleRestoreFileChange(e)}
                className="sr-only"
              />
            </label>
          </div>
        </div>

        {backupNotice && (
          <p className="text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded-md px-3.5 py-2.5 font-mono">
            {backupNotice}
          </p>
        )}

        {restoreSummary && (
          <p className="text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded-md px-3.5 py-2.5">
            {restoreSummary.summary}
          </p>
        )}

        {backupError && (
          <p className="text-xs text-[#B91C1C] bg-red-50 border border-red-200 rounded-md px-3.5 py-2.5">
            {backupError}
          </p>
        )}
      </section>
    </div>
  );
};
