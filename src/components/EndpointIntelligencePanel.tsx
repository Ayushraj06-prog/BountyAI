import React, { useEffect, useState } from 'react';
import type {
  ApiEndpointRecord,
  EndpointImportFormat,
  EndpointImportResult,
  EndpointRecord,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface EndpointIntelligencePanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
}

const SAMPLE_ENDPOINT_INPUTS: Record<EndpointImportFormat, string> = {
  katana: `GET https://portal.acmecloud.example/login?redirect=/dashboard
POST https://api.acmecloud.example/v2/users/4821/profile
GET https://api.acmecloud.example/v2/accounts/991/statements?year=2026
GET https://payments-internal.acmecloud.example/settle`,
  openapi: JSON.stringify(
    {
      openapi: '3.0.3',
      servers: [{ url: 'https://api.acmecloud.example' }],
      paths: {
        '/v2/accounts/{accountId}/transfers': {
          get: {
            operationId: 'listAccountTransfers',
            parameters: [{ name: 'limit', in: 'query' }],
            responses: {
              '200': {
                content: {
                  'application/json': {
                    schema: { properties: { iban: { type: 'string' }, balance: { type: 'number' } } },
                  },
                },
              },
            },
          },
        },
        '/v2/auth/token': {
          post: {
            operationId: 'issueAccessToken',
            requestBody: {
              content: {
                'application/json': {
                  schema: { properties: { email: { type: 'string' }, password: { type: 'string' } } },
                },
              },
            },
            responses: { '200': {} },
          },
        },
      },
    },
    null,
    2,
  ),
  har: JSON.stringify(
    {
      log: {
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://api.acmecloud.example/v2/orders/550/refund?reason=duplicate',
              postData: { text: JSON.stringify({ orderId: 550, customerEmail: 'test@example.com' }) },
            },
            response: {
              content: { text: JSON.stringify({ status: 'pending', role: 'standard' }) },
            },
          },
        ],
      },
    },
    null,
    2,
  ),
  burp: JSON.stringify([
    { method: 'GET', url: 'https://portal.acmecloud.example/api/v1/settings?tab=security' },
    { method: 'POST', url: 'https://portal.acmecloud.example/auth/mfa/verify' },
  ]),
  zap: JSON.stringify([
    { method: 'GET', uri: 'https://portal.acmecloud.example/v2/documents/1029' },
  ]),
  javascript: `fetch("/api/v2/organizations/{orgId}/members?role=admin");
const oauthUrl = "https://portal.acmecloud.example/oauth/authorize?client_id=web";`,
};

export const EndpointIntelligencePanel: React.FC<EndpointIntelligencePanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const [tab, setTab] = useState<'endpoints' | 'apis'>('endpoints');
  const [endpoints, setEndpoints] = useState<EndpointRecord[]>([]);
  const [apiEndpoints, setApiEndpoints] = useState<ApiEndpointRecord[]>([]);
  const [format, setFormat] = useState<EndpointImportFormat>('openapi');
  const [baseOrigin, setBaseOrigin] = useState('https://portal.acmecloud.example');
  const [rawContent, setRawContent] = useState('');
  const [result, setResult] = useState<EndpointImportResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadData = async (progId: string) => {
    const data = await api.listEndpoints(progId);
    setEndpoints(data.endpoints);
    setApiEndpoints(data.apiEndpoints);
  };

  useEffect(() => {
    if (activeProgram) {
      void loadData(activeProgram.id);
    }
  }, [activeProgram?.id]);

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !rawContent.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const imported = await api.importEndpoints(
        activeProgram.id,
        format,
        rawContent,
        format === 'javascript' || format === 'openapi' ? baseOrigin : undefined,
      );
      setResult(imported);
      await Promise.all([loadData(activeProgram.id), onRefreshGlobal()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Endpoint import failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Endpoint &amp; API Security Intelligence
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Parse Katana, Burp Suite, OWASP ZAP, OpenAPI specs, HAR archives, and JavaScript routes
            to map parameters, authentication routes, sensitive schema fields, and object-reference leads.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <select
            value={activeProgram?.id ?? ''}
            onChange={(e) => onSelectProgram(e.target.value)}
            className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
          >
            {programs.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>

          <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
            <button
              type="button"
              onClick={() => setTab('endpoints')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                tab === 'endpoints' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Endpoints ({endpoints.length})
            </button>
            <button
              type="button"
              onClick={() => setTab('apis')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                tab === 'apis' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              API Schema Audit ({apiEndpoints.length})
            </button>
          </div>
        </div>
      </div>

      {/* Importer */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Import Endpoint / API Artifact</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Query credentials are automatically redacted and out-of-scope URLs are dropped.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as EndpointImportFormat)}
              className="px-3 py-1.5 text-xs border border-slate-200 rounded-md bg-white"
            >
              <option value="openapi">OpenAPI / Swagger JSON</option>
              <option value="katana">Katana URL List / JSON</option>
              <option value="har">HAR Archive JSON</option>
              <option value="burp">Burp Suite JSON Export</option>
              <option value="zap">OWASP ZAP Export</option>
              <option value="javascript">JavaScript Bundle Routes</option>
            </select>
            <button
              type="button"
              onClick={() => setRawContent(SAMPLE_ENDPOINT_INPUTS[format])}
              className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md whitespace-nowrap"
            >
              Load Sample
            </button>
          </div>
        </div>

        <form onSubmit={handleImport} className="space-y-3">
          {(format === 'javascript' || format === 'openapi') && (
            <div className="max-w-md">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Base Origin (for relative JS routes or fallback OpenAPI host)
              </label>
              <input
                type="url"
                value={baseOrigin}
                onChange={(e) => setBaseOrigin(e.target.value)}
                className="w-full px-3 py-1.5 text-xs font-mono border border-slate-200 rounded-md"
              />
            </div>
          )}

          <textarea
            rows={5}
            value={rawContent}
            onChange={(e) => setRawContent(e.target.value)}
            placeholder="Paste OpenAPI JSON, HAR JSON, Katana URLs, Burp/ZAP export, or JavaScript snippet..."
            className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
          />

          <div className="flex flex-wrap items-center gap-4">
            <button
              type="submit"
              disabled={busy || !activeProgram || !rawContent.trim()}
              className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
            >
              {busy ? 'Analyzing Artifact...' : 'Import & Analyze Endpoints'}
            </button>
            {error && <span className="text-xs text-[#B91C1C]">{error}</span>}
            {result && (
              <span className="text-xs font-mono tabular-nums text-slate-700">
                Endpoints +{result.importedEndpoints} · APIs {result.apiEndpointsCreated} · Auth
                routes {result.authRoutesIdentified} · Object-ref leads {result.objectRefLeads} ·{' '}
                <span className="text-[#B91C1C]">Rejected {result.rejectedOutOfScope}</span>
              </span>
            )}
          </div>
        </form>
      </section>

      {tab === 'endpoints' ? (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">Discovered Endpoints</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Method</th>
                  <th className="py-2.5 px-4">Normalized Path Pattern</th>
                  <th className="py-2.5 px-4">Query / Form Params</th>
                  <th className="py-2.5 px-4">Classification</th>
                  <th className="py-2.5 px-6 text-right">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {endpoints.map((ep) => (
                  <tr key={ep.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-6 font-mono font-semibold text-slate-900 whitespace-nowrap">
                      {ep.httpMethod}
                    </td>
                    <td className="py-3 px-4">
                      <p className="font-mono text-slate-900">{ep.pathPattern}</p>
                      <p className="font-mono text-[11px] text-slate-400 truncate max-w-[360px]">
                        {ep.url}
                      </p>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600">
                      {[...ep.queryParams, ...ep.formFields].join(', ') || '—'}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {ep.isAuthRoute ? (
                        <span className="text-[#B45309] font-medium">Authentication route</span>
                      ) : (
                        <span className="text-slate-500">Application route</span>
                      )}
                    </td>
                    <td className="py-3 px-6 text-right font-mono text-slate-500">{ep.sourceTool}</td>
                  </tr>
                ))}
                {endpoints.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-sm text-slate-500">
                      No endpoints imported for this program yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">
              API Security Intelligence &amp; Object-Reference Leads
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Operation</th>
                  <th className="py-2.5 px-4">Spec</th>
                  <th className="py-2.5 px-4">Sensitive Schema Fields</th>
                  <th className="py-2.5 px-6 text-right">Object-Reference Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {apiEndpoints.map((apiEp) => (
                  <tr key={apiEp.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-6">
                      <p className="font-mono font-semibold text-slate-900">
                        {apiEp.httpMethod ?? 'GET'} {apiEp.pathPattern ?? apiEp.operationId}
                      </p>
                      <p className="text-[11px] text-slate-500 font-mono">{apiEp.operationId}</p>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600">{apiEp.specVersion}</td>
                    <td className="py-3 px-4 font-mono text-slate-700">
                      {apiEp.sensitiveFields.length > 0 ? apiEp.sensitiveFields.join(', ') : 'None flagged'}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap">
                      {apiEp.objectRefRisk ? (
                        <span className="text-[#B45309] font-medium">
                          Manual authorization review recommended
                        </span>
                      ) : (
                        <span className="text-slate-500">Standard</span>
                      )}
                    </td>
                  </tr>
                ))}
                {apiEndpoints.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-sm text-slate-500">
                      Import an OpenAPI spec or HAR archive to audit API structures.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
