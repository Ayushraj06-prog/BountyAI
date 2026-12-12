import React, { useEffect, useMemo, useState } from 'react';
import type {
  AssetImportFormat,
  AssetImportResult,
  AssetRecord,
  AttackSurfaceGraph,
  GraphNode,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface AssetIntelligencePanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
}

const SAMPLE_OUTPUTS: Record<AssetImportFormat, string> = {
  subfinder: `auth.acmecloud.example
billing-api.acmecloud.example
status.acmecloud.example
payments-internal.acmecloud.example
outside.unrelated-domain.example`,
  httpx: `{"url":"https://auth.acmecloud.example","status_code":200,"title":"Acme SSO","webserver":"Cloudflare","tech":["React","Auth0","Cloudflare"],"a":["198.51.100.60"]}
{"url":"https://billing-api.acmecloud.example","status_code":200,"title":"Billing API","webserver":"nginx/1.25","tech":["Kong","Node.js","PostgreSQL"],"a":["198.51.100.61"]}
{"url":"https://payments-internal.acmecloud.example","status_code":403,"title":"Internal PCI"}`,
  amass: `{"name":"cdn.acmecloud.example","addresses":[{"ip":"198.51.100.70"}]}
{"name":"docs.acmecloud.example","addresses":[{"ip":"198.51.100.71"}]}`,
  dns: `auth.acmecloud.example A 198.51.100.60
billing-api.acmecloud.example CNAME gateway.acmecloud.example
status.acmecloud.example A 198.51.100.62`,
  ct_logs: `[{"issuer_name":"Let's Encrypt","name_value":"*.acmecloud.example\\ncheckout.acmecloud.example\\nmobile-api.acmecloud.example"}]`,
};

const NODE_COLORS: Record<GraphNode['kind'], { fill: string; stroke: string; text: string }> = {
  PROGRAM: { fill: '#0F172A', stroke: '#0F172A', text: '#FFFFFF' },
  APEX_DOMAIN: { fill: '#EFF6FF', stroke: '#1D4ED8', text: '#1E3A8A' },
  SUBDOMAIN: { fill: '#FFFFFF', stroke: '#64748B', text: '#0F172A' },
  HOST_IP: { fill: '#F8FAFC', stroke: '#94A3B8', text: '#334155' },
  TECHNOLOGY: { fill: '#F0FDF4', stroke: '#15803D', text: '#166534' },
  ENDPOINT: { fill: '#FFFBEB', stroke: '#B45309', text: '#92400E' },
  FINDING: { fill: '#FEF2F2', stroke: '#B91C1C', text: '#991B1B' },
};

const LAYER_ORDER: GraphNode['kind'][] = [
  'PROGRAM',
  'APEX_DOMAIN',
  'SUBDOMAIN',
  'HOST_IP',
  'TECHNOLOGY',
  'ENDPOINT',
  'FINDING',
];

export const AssetIntelligencePanel: React.FC<AssetIntelligencePanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const [viewTab, setViewTab] = useState<'inventory' | 'graph'>('inventory');
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [graph, setGraph] = useState<AttackSurfaceGraph | null>(null);
  const [format, setFormat] = useState<AssetImportFormat>('httpx');
  const [rawContent, setRawContent] = useState('');
  const [importResult, setImportResult] = useState<AssetImportResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [search, setSearch] = useState('');

  const loadData = async (progId: string) => {
    const [assetList, graphData] = await Promise.all([
      api.listAssets(progId),
      api.getAttackSurfaceGraph(progId),
    ]);
    setAssets(assetList);
    setGraph(graphData);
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
      const result = await api.importAssets(activeProgram.id, format, rawContent);
      setImportResult(result);
      await Promise.all([loadData(activeProgram.id), onRefreshGlobal()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Asset import failed');
    } finally {
      setBusy(false);
    }
  };

  const filteredAssets = useMemo(() => {
    if (!search.trim()) return assets;
    const q = search.toLowerCase();
    return assets.filter(
      (a) =>
        a.normalizedIdentifier.toLowerCase().includes(q) ||
        a.sourceTool.toLowerCase().includes(q) ||
        a.technologies.some((t) => t.name.toLowerCase().includes(q)),
    );
  }, [assets, search]);

  // Compute deterministic layered SVG layout for the Attack-Surface Graph
  const graphLayout = useMemo(() => {
    if (!graph) return { positions: new Map<string, { x: number; y: number }>(), width: 1000, height: 420 };
    const buckets = new Map<GraphNode['kind'], GraphNode[]>();
    for (const kind of LAYER_ORDER) buckets.set(kind, []);
    for (const node of graph.nodes) {
      buckets.get(node.kind)?.push(node);
    }
    const nonEmptyLayers = LAYER_ORDER.filter((k) => (buckets.get(k)?.length ?? 0) > 0);
    const colWidth = 210;
    const width = Math.max(900, nonEmptyLayers.length * colWidth + 60);
    const maxRows = Math.max(1, ...nonEmptyLayers.map((k) => buckets.get(k)?.length ?? 1));
    const height = Math.max(360, maxRows * 68 + 70);

    const positions = new Map<string, { x: number; y: number }>();
    nonEmptyLayers.forEach((kind, colIdx) => {
      const nodes = buckets.get(kind) ?? [];
      const x = 110 + colIdx * colWidth;
      const spacing = height / (nodes.length + 1);
      nodes.forEach((n, rowIdx) => {
        positions.set(n.id, { x, y: Math.round(spacing * (rowIdx + 1)) });
      });
    });

    return { positions, width, height };
  }, [graph]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Asset Intelligence &amp; Attack Surface Graph
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Import authorized Subfinder, Amass, httpx, DNS, and CT log outputs. Every asset passes
            the Phase 1 Authorization Engine before storage and technology classification.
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
                {p.name} ({p.authorizationStatus})
              </option>
            ))}
          </select>

          <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
            <button
              type="button"
              onClick={() => setViewTab('inventory')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                viewTab === 'inventory' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Inventory ({assets.length})
            </button>
            <button
              type="button"
              onClick={() => setViewTab('graph')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                viewTab === 'graph' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Surface Graph ({graph?.nodes.length ?? 0})
            </button>
          </div>
        </div>
      </div>

      {/* Authorized Discovery Output Importer */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Import Discovery Dataset</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Out-of-scope, excluded, and private-network targets are automatically rejected and logged.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as AssetImportFormat)}
              className="px-3 py-1.5 text-xs border border-slate-200 rounded-md bg-white"
            >
              <option value="httpx">httpx JSON / Text</option>
              <option value="subfinder">Subfinder Output</option>
              <option value="amass">Amass JSON / Text</option>
              <option value="dns">DNS Records</option>
              <option value="ct_logs">Certificate Transparency JSON</option>
            </select>
            <button
              type="button"
              onClick={() => setRawContent(SAMPLE_OUTPUTS[format])}
              className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md whitespace-nowrap"
            >
              Load Sample
            </button>
          </div>
        </div>

        <form onSubmit={handleImport} className="space-y-3">
          <textarea
            rows={4}
            value={rawContent}
            onChange={(e) => setRawContent(e.target.value)}
            placeholder="Paste Subfinder, Amass, httpx JSON/NDJSON, DNS records, or CT log output..."
            className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
          />
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="submit"
              disabled={busy || !activeProgram || !rawContent.trim()}
              className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
            >
              {busy ? 'Importing & Checking Scope...' : 'Import Authorized Assets'}
            </button>
            {error && <span className="text-xs text-[#B91C1C]">{error}</span>}
            {importResult && (
              <span className="text-xs font-mono tabular-nums text-slate-700">
                Imported {importResult.importedCount} · Duplicates {importResult.duplicateCount} ·{' '}
                <span className="text-[#B91C1C]">
                  Rejected out-of-scope {importResult.rejectedOutOfScopeCount}
                </span>{' '}
                · Technologies +{importResult.technologiesDetected}
              </span>
            )}
          </div>
        </form>
      </section>

      {viewTab === 'inventory' ? (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <h2 className="text-base font-semibold text-slate-900">Normalized Asset Inventory</h2>
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter hostname, source, or technology..."
              className="w-64 px-3 py-1.5 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Asset / Hostname</th>
                  <th className="py-2.5 px-4">Type</th>
                  <th className="py-2.5 px-4">Resolved IPs</th>
                  <th className="py-2.5 px-4">Technologies</th>
                  <th className="py-2.5 px-4">Source</th>
                  <th className="py-2.5 px-6 text-right">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {filteredAssets.map((asset) => (
                  <tr key={asset.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-6">
                      <p className="font-mono font-medium text-slate-900">{asset.normalizedIdentifier}</p>
                      <p className="font-mono text-[11px] text-slate-400">{asset.identifier}</p>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                      {asset.assetType}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700">
                      {asset.hosts.length > 0
                        ? asset.hosts.map((h) => h.ipAddress).join(', ')
                        : '—'}
                    </td>
                    <td className="py-3 px-4 text-slate-700">
                      {asset.technologies.length > 0
                        ? asset.technologies
                            .map((t) => (t.version ? `${t.name} ${t.version}` : t.name))
                            .join(' · ')
                        : '—'}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-500">{asset.sourceTool}</td>
                    <td className="py-3 px-6 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {new Date(asset.lastSeenAt).toLocaleDateString()}
                    </td>
                  </tr>
                ))}
                {filteredAssets.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-sm text-slate-500">
                      No authorized assets imported for this program yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Attack-Surface Relationship Graph
              </h2>
              <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                {graph?.nodes.length ?? 0} nodes · {graph?.edges.length ?? 0} relationships
              </p>
            </div>
            <div className="text-xs text-slate-500 flex flex-wrap gap-3">
              <span>Program</span>
              <span aria-hidden="true">·</span>
              <span className="text-[#1D4ED8]">Apex</span>
              <span aria-hidden="true">·</span>
              <span className="text-slate-800">Subdomain</span>
              <span aria-hidden="true">·</span>
              <span className="text-[#15803D]">Technology</span>
              <span aria-hidden="true">·</span>
              <span className="text-[#B45309]">Endpoint</span>
              <span aria-hidden="true">·</span>
              <span className="text-[#B91C1C]">Finding</span>
            </div>
          </div>

          <div className="overflow-x-auto border border-slate-200 rounded-md bg-[#F8FAFC]">
            <svg
              width={graphLayout.width}
              height={graphLayout.height}
              viewBox={`0 0 ${graphLayout.width} ${graphLayout.height}`}
              className="block"
            >
              {(graph?.edges ?? []).map((edge, idx) => {
                const src = graphLayout.positions.get(edge.source);
                const dst = graphLayout.positions.get(edge.target);
                if (!src || !dst) return null;
                return (
                  <line
                    key={idx}
                    x1={src.x + 82}
                    y1={src.y}
                    x2={dst.x - 82}
                    y2={dst.y}
                    stroke="#CBD5E1"
                    strokeWidth={1.25}
                  />
                );
              })}

              {(graph?.nodes ?? []).map((node) => {
                const pos = graphLayout.positions.get(node.id);
                if (!pos) return null;
                const style = NODE_COLORS[node.kind];
                const label = node.label.length > 22 ? `${node.label.slice(0, 20)}…` : node.label;
                return (
                  <g key={node.id} transform={`translate(${pos.x - 82}, ${pos.y - 19})`}>
                    <rect
                      width={164}
                      height={38}
                      rx={6}
                      fill={style.fill}
                      stroke={style.stroke}
                      strokeWidth={1.2}
                    />
                    <text
                      x={10}
                      y={15}
                      fontSize={9}
                      fill={node.kind === 'PROGRAM' ? '#94A3B8' : '#64748B'}
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.kind}
                    </text>
                    <text
                      x={10}
                      y={29}
                      fontSize={11}
                      fontWeight={600}
                      fill={style.text}
                      fontFamily="Public Sans, sans-serif"
                    >
                      {label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </section>
      )}
    </div>
  );
};
