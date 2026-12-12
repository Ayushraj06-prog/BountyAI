import React, { useEffect, useState } from 'react';
import type { PlatformSettings } from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface SettingsPanelProps {
  onOpenArchitecture: () => void;
}

export const SettingsPanel: React.FC<SettingsPanelProps> = ({ onOpenArchitecture }) => {
  const [settings, setSettings] = useState<PlatformSettings | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSettings()
      .then(setSettings)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load settings'));
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Platform Configuration &amp; Safeguards
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Read-only runtime status for server-side AI backends, authorization defaults, data
            storage, and security invariants. Credentials are managed exclusively via environment
            secrets and never exposed in the browser.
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
                <dd className="font-mono text-slate-700 truncate max-w-[240px]" title={settings.dbPath}>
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
    </div>
  );
};
