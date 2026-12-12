import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  FileJson,
  Globe,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  Users,
} from 'lucide-react';
import type { AutoTriageResult, ProgramSummary } from '../shared/types.ts';
import { api } from '../lib/api.ts';
import { prepareUploadedFileContent } from '../lib/harCompactor.ts';
import type { NavSection } from './Layout.tsx';
import { BeginnersPlaybookTab } from './BeginnersPlaybookTab.tsx';

interface UploadGuidePanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
  onNavigate: (section: NavSection, programId?: string) => void;
  onNewProgram: () => void;
  onOpenHelp: (prompt?: string) => void;
}

type GuideMethodId = 'har' | 'openapi' | 'javascript' | 'dual_account' | 'tools';
type BrowserChoice = 'chrome_edge' | 'firefox';
type ToolChoice = 'zap' | 'burp' | 'cli';

const SAMPLE_SNIPPETS: Record<Exclude<GuideMethodId, 'dual_account'>, { fileName: string; content: string }> = {
  har: {
    fileName: 'sample-capture.har',
    content: JSON.stringify(
      {
        log: {
          version: '1.2',
          entries: [
            {
              request: {
                method: 'GET',
                url: 'https://api.acmecloud.example/v2/invoices/10492?expand=customer&redirect=/billing',
              },
              response: { status: 200 },
            },
            {
              request: {
                method: 'POST',
                url: 'https://api.acmecloud.example/v2/admin/export-users?role=admin',
              },
              response: { status: 200 },
            },
          ],
        },
      },
      null,
      2,
    ),
  },
  openapi: {
    fileName: 'sample-openapi.json',
    content: JSON.stringify(
      {
        openapi: '3.0.3',
        info: { title: 'Sample API Spec', version: '1.0.0' },
        servers: [{ url: 'https://api.acmecloud.example' }],
        paths: {
          '/v2/invoices/{invoiceId}': {
            get: {
              summary: 'Fetch invoice details',
              parameters: [{ name: 'invoiceId', in: 'path', required: true, schema: { type: 'string' } }],
              responses: { '200': { description: 'OK' } },
            },
          },
          '/v2/users/{userId}/billing': {
            get: {
              summary: 'Fetch user billing profile',
              parameters: [{ name: 'userId', in: 'path', required: true, schema: { type: 'string' } }],
              responses: { '200': { description: 'OK' } },
            },
          },
        },
      },
      null,
      2,
    ),
  },
  javascript: {
    fileName: 'app-bundle.js',
    content: `// Example frontend bundle excerpt
const API_BASE = "https://api.acmecloud.example";
export async function loadInvoice(id) {
  return fetch(API_BASE + "/v2/invoices/" + id + "?include=taxId");
}
export async function exportAuditCsv() {
  return fetch("/v2/internal/reports/export?format=csv", { method: "POST" });
}
window.addEventListener("message", (ev) => {
  document.getElementById("preview").innerHTML = ev.data.html;
});`,
  },
  tools: {
    fileName: 'subfinder-sample.txt',
    content: [
      'api.acmecloud.example',
      'portal.acmecloud.example',
      'staging-api.acmecloud.example',
    ].join('\n'),
  },
};

const METHOD_CARDS: Array<{
  id: GuideMethodId;
  number: string;
  title: string;
  subtitle: string;
  difficulty: string;
  accepts: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'har',
    number: '01',
    title: 'Browser HAR File',
    subtitle: 'Record normal browsing in Chrome, Edge, or Firefox.',
    difficulty: 'Easiest · No extra software',
    accepts: '.har, .json',
    icon: Globe,
  },
  {
    id: 'openapi',
    number: '02',
    title: 'OpenAPI / Swagger',
    subtitle: 'Compare official API docs against live traffic.',
    difficulty: 'Fast · Finds Shadow APIs',
    accepts: '.json',
    icon: FileJson,
  },
  {
    id: 'javascript',
    number: '03',
    title: 'Frontend JS Bundle',
    subtitle: 'Uncover hidden endpoints and risky DOM sinks.',
    difficulty: 'Browser DevTools only',
    accepts: '.js, .mjs, .txt',
    icon: FileCode2,
  },
  {
    id: 'dual_account',
    number: '04',
    title: 'Two-Account Responses',
    subtitle: 'Check if Account B can read Account A data.',
    difficulty: 'Best for IDOR & Access Control',
    accepts: 'Paste in Bug Hunting Lab',
    icon: Users,
  },
  {
    id: 'tools',
    number: '05',
    title: 'Security Tool Exports',
    subtitle: 'Import OWASP ZAP, Burp Suite, Subfinder, httpx, Katana, Nuclei.',
    difficulty: 'Optional · Deeper coverage',
    accepts: '.json, .ndjson, .txt',
    icon: Terminal,
  },
];

export const UploadGuidePanel: React.FC<UploadGuidePanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
  onNavigate,
  onNewProgram,
  onOpenHelp,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;

  const [guideView, setGuideView] = useState<'playbook' | 'upload'>('playbook');
  const [selectedMethod, setSelectedMethod] = useState<GuideMethodId>('har');
  const [browser, setBrowser] = useState<BrowserChoice>('chrome_edge');
  const [toolChoice, setToolChoice] = useState<ToolChoice>('zap');
  const [completedSteps, setCompletedSteps] = useState<Record<string, boolean>>({});
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Direct inline upload state
  const [fileName, setFileName] = useState('');
  const [rawContent, setRawContent] = useState('');
  const [baseOrigin, setBaseOrigin] = useState('https://api.acmecloud.example');
  const [runAgentsWorkflow, setRunAgentsWorkflow] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [compactionNotice, setCompactionNotice] = useState<string | null>(null);
  const [triageResult, setTriageResult] = useState<AutoTriageResult | null>(null);

  const isProgramAuthorized = activeProgram?.authorizationStatus === 'AUTHORIZED';
  const hasAllowRules = (activeProgram?.allowRuleCount ?? 0) > 0;
  const isReadyToUpload = Boolean(activeProgram && isProgramAuthorized && hasAllowRules);

  const currentSteps = useMemo<Array<{ id: string; title: string; detail: string; copyable?: string }>>(() => {
    if (selectedMethod === 'har') {
      return [
        {
          id: 'har-1',
          title: 'Open your website and launch Developer Tools',
          detail:
            browser === 'chrome_edge'
              ? 'Open your authorized site in Google Chrome or Microsoft Edge, then press F12 (or Ctrl+Shift+I on Windows/Linux, Cmd+Option+I on Mac).'
              : 'Open your authorized site in Mozilla Firefox, then press F12 (or Ctrl+Shift+I on Windows/Linux, Cmd+Option+I on Mac).',
        },
        {
          id: 'har-2',
          title: 'Switch to the Network tab and enable Preserve log',
          detail:
            browser === 'chrome_edge'
              ? 'Click the "Network" tab at the top of DevTools and check the "Preserve log" box so requests stay recorded across page navigations.'
              : 'Click the "Network" tab at the top of DevTools, open the gear icon on the right, and enable "Persist Logs".',
        },
        {
          id: 'har-3',
          title: 'Use your website normally for 1–2 minutes',
          detail:
            'Log into a test account you own and click through key features: profile, settings, search, invoices/orders, uploads, and dashboard pages.',
        },
        {
          id: 'har-4',
          title: 'Export the captured traffic as a .har file',
          detail:
            browser === 'chrome_edge'
              ? 'Right-click any row in the Network list and pick "Save all as HAR with content" (or click the down-arrow Export HAR icon in the toolbar).'
              : 'Click the gear icon at the top-right of the Network panel and select "Save All As HAR".',
        },
        {
          id: 'har-5',
          title: 'Upload the .har file right below',
          detail:
            'BountyAI automatically redacts cookies, session tokens, and passwords, blocks out-of-scope domains, and ranks your top security leads.',
        },
      ];
    }

    if (selectedMethod === 'openapi') {
      return [
        {
          id: 'api-1',
          title: 'Locate your OpenAPI or Swagger JSON file',
          detail:
            'Grab openapi.json or swagger.json directly from your project repository, export your API collection as OpenAPI 3.0 JSON from Postman/Insomnia, or download it from your app’s documentation path.',
          copyable: '/openapi.json',
        },
        {
          id: 'api-2',
          title: 'Check common documentation paths on your own app (optional)',
          detail:
            'Many backend frameworks serve the spec automatically at /swagger.json, /openapi.json, or /v3/api-docs. Save the JSON response to your computer.',
          copyable: '/v3/api-docs',
        },
        {
          id: 'api-3',
          title: 'Upload the .json spec below to map documented routes',
          detail:
            'BountyAI parses every route, method, parameter, and schema field so it can flag sensitive data exposure and compare against observed traffic to find undocumented Shadow APIs.',
        },
      ];
    }

    if (selectedMethod === 'javascript') {
      return [
        {
          id: 'js-1',
          title: 'Filter Network requests by JS in DevTools',
          detail:
            'Press F12 on your site → click the "Network" tab → click the "JS" filter button → refresh the page (F5 / Cmd+R).',
        },
        {
          id: 'js-2',
          title: 'Open your app’s main JavaScript bundle',
          detail:
            'Look for your application bundle (typically named app.js, main.js, index-*.js, or main.chunk.js) rather than third-party analytics scripts.',
        },
        {
          id: 'js-3',
          title: 'Copy or save the Response text',
          detail:
            'Click the file → open the "Response" tab → copy the JavaScript code (or right-click the request → Open in new tab → Save As .js).',
        },
        {
          id: 'js-4',
          title: 'Set your Base Origin and upload or paste below',
          detail:
            'Enter your site origin (for example https://yourdomain.com) so relative paths like /api/admin/export resolve cleanly, then run Auto-Triage.',
        },
      ];
    }

    if (selectedMethod === 'dual_account') {
      return [
        {
          id: 'dual-1',
          title: 'Prepare two test accounts that you own',
          detail:
            'Create Account A (owner) and Account B (second user or lower-privilege role) inside your own app or explicitly authorized staging environment.',
        },
        {
          id: 'dual-2',
          title: 'Capture Account A’s private API response',
          detail:
            'Log in as Account A in a normal browser window. Open DevTools → Network → Fetch/XHR, view a private item (like an invoice, order, or profile), click the request, and copy the JSON under the "Response" tab.',
        },
        {
          id: 'dual-3',
          title: 'Capture Account B’s response in an Incognito window',
          detail:
            'Open a Private / Incognito window, log in as Account B, check what Account B receives when viewing the same endpoint, and note the HTTP status code and JSON response.',
        },
        {
          id: 'dual-4',
          title: 'Compare both responses in Bug Hunting Lab',
          detail:
            'Click "Open Access Control Diff" below, paste Account A and Account B responses, and run the analyzer to highlight leaked PII, shared fields, and IDOR/BOLA indicators.',
        },
      ];
    }

    // Security tool exports
    if (toolChoice === 'zap') {
      return [
        {
          id: 'zap-1',
          title: 'Run an authorized passive or standard crawl in OWASP ZAP',
          detail:
            'Ensure your OWASP ZAP context is strictly limited to your allowed domains before collecting site tree data or alerts.',
        },
        {
          id: 'zap-2',
          title: 'Export the Traditional JSON Report',
          detail:
            'In OWASP ZAP’s top menu, click Report → Generate Report → choose Template: "Traditional JSON Report" → save the .json file.',
        },
        {
          id: 'zap-3',
          title: 'Drop the ZAP .json file below',
          detail:
            'BountyAI imports alerts as UNVERIFIED findings, runs false-positive checks, flags missing evidence, and attaches remediation guidance.',
        },
      ];
    }

    if (toolChoice === 'burp') {
      return [
        {
          id: 'burp-1',
          title: 'Collect authorized traffic in Burp Suite Proxy',
          detail:
            'Set your Target Scope inside Burp Suite to match your Scope Studio rules so only permitted hosts are captured.',
        },
        {
          id: 'burp-2',
          title: 'Export JSON items or copy raw HTTP messages',
          detail:
            'Export selected Site Map / HTTP History items as JSON for bulk upload below, or copy a single raw HTTP request/response to inspect in Bug Hunting Lab → JWT, CORS & Header Inspector.',
        },
        {
          id: 'burp-3',
          title: 'Upload the exported file below',
          detail:
            'Credentials and cookies are redacted automatically before analysis or AI triage.',
        },
      ];
    }

    return [
      {
        id: 'cli-1',
        title: 'Save authorized discovery outputs to .txt or .json files',
        detail:
          'Keep outputs from Subfinder (hostnames list), httpx (JSONL/NDJSON), Katana (URLs list), or Nuclei (JSONL/JSON) from your authorized target.',
      },
      {
        id: 'cli-2',
        title: 'Check the file size (max 500 KB per upload)',
        detail:
          'If a full recon file is larger than 500 KB, split it by subdomain or tool output before uploading.',
      },
      {
        id: 'cli-3',
        title: 'Upload below — format is auto-detected',
        detail:
          'BountyAI detects Subfinder, httpx, Katana, and Nuclei formats automatically, deduplicates assets, and blocks any out-of-scope lines.',
      },
    ];
  }, [selectedMethod, browser, toolChoice]);

  const completedCount = currentSteps.filter((step) => completedSteps[step.id]).length;

  const toggleStep = (id: string) => {
    setCompletedSteps((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedText(text);
      setTimeout(() => setCopiedText(null), 1800);
    } catch {
      setCopiedText(null);
    }
  };

  const handleMethodChange = (method: GuideMethodId) => {
    setSelectedMethod(method);
    setUploadError(null);
    setTriageResult(null);
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadError(null);
    setCompactionNotice(null);
    try {
      const prepared = await prepareUploadedFileContent(file);
      setFileName(file.name);
      setRawContent(prepared.content);
      setCompactionNotice(prepared.notice);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Unable to read uploaded file');
    }
  };

  const handleLoadSample = () => {
    if (selectedMethod === 'dual_account') return;
    const sample = SAMPLE_SNIPPETS[selectedMethod];
    setFileName(sample.fileName);
    setRawContent(sample.content);
    setUploadError(null);
  };

  const handleRunUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !rawContent.trim()) return;
    setUploading(true);
    setUploadError(null);
    try {
      const res = await api.runAutoTriage({
        programId: activeProgram.id,
        fileName: fileName || undefined,
        rawContent,
        baseOrigin: selectedMethod === 'javascript' ? baseOrigin.trim() || undefined : undefined,
        runAgentsWorkflow,
      });
      setTriageResult(res);
      await onRefreshGlobal();
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Beginner&apos;s Playbook &amp; Upload Guide
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Follow the full Start-to-Payout bug-hunting playbook, or jump straight into step-by-step
            instructions to capture and upload browser HAR files, API specs, JS bundles, and tool
            exports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <select
            aria-label="Target program for uploads"
            value={activeProgram?.id ?? ''}
            onChange={(e) => onSelectProgram(e.target.value)}
            className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white text-slate-800"
          >
            {programs.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.authorizationStatus})
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() =>
              onOpenHelp(
                'I am on the Beginner Playbook & Upload Guide. Walk me through starting my first real bug hunt.',
              )
            }
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-slate-50 rounded-lg whitespace-nowrap"
          >
            <HelpCircle className="w-4 h-4" />
            <span>Ask Help Agent</span>
          </button>
        </div>
      </div>

      {/* Mode Switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        <button
          type="button"
          onClick={() => setGuideView('playbook')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
            guideView === 'playbook'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Complete Beginner&apos;s Playbook (Start → Payout)
        </button>
        <button
          type="button"
          onClick={() => setGuideView('upload')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
            guideView === 'upload'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Capture &amp; Direct File Upload (HAR / JS / OpenAPI / Tools)
        </button>
      </div>

      {guideView === 'playbook' ? (
        <BeginnersPlaybookTab
          activeProgramId={activeProgram?.id ?? null}
          activeProgramName={activeProgram?.name ?? null}
          onNavigate={onNavigate}
          onSwitchToUpload={() => setGuideView('upload')}
          onOpenHelp={onOpenHelp}
        />
      ) : (
        <>
      {/* Step 0: Live Authorization Readiness Check */}
      <section className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            {isReadyToUpload ? (
              <ShieldCheck className="w-5 h-5 text-[#15803D] shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-[#B45309] shrink-0 mt-0.5" />
            )}
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-semibold text-slate-900">
                  Step 0. Pre-Upload Readiness Check
                </span>
                <span aria-hidden="true" className="text-slate-300">
                  ·
                </span>
                <span
                  className={
                    isReadyToUpload
                      ? 'text-xs font-medium text-[#15803D]'
                      : 'text-xs font-medium text-[#B45309]'
                  }
                >
                  {isReadyToUpload
                    ? 'Ready to upload files'
                    : 'Finish program & scope setup before uploading your own site'}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600">
                <span>
                  1. Program:{' '}
                  <strong className="text-slate-900">
                    {activeProgram ? activeProgram.name : 'None selected'}
                  </strong>{' '}
                  (
                  <span
                    className={
                      isProgramAuthorized
                        ? 'text-[#15803D] font-medium'
                        : 'text-[#B45309] font-medium'
                    }
                  >
                    {activeProgram?.authorizationStatus ?? 'NONE'}
                  </span>
                  )
                </span>
                <span aria-hidden="true" className="text-slate-300">
                  ·
                </span>
                <span className="font-mono tabular-nums">
                  2. Scope Rules:{' '}
                  <strong className={hasAllowRules ? 'text-[#15803D]' : 'text-[#B45309]'}>
                    {activeProgram?.allowRuleCount ?? 0} ALLOW
                  </strong>{' '}
                  / {activeProgram?.excludeRuleCount ?? 0} EXCLUDE
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onNewProgram}
              className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg whitespace-nowrap"
            >
              Add My Website Program
            </button>
            <button
              type="button"
              onClick={() => onNavigate('scope', activeProgram?.id)}
              className="px-3.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap"
            >
              Add Domain in Scope Studio
            </button>
          </div>
        </div>
      </section>

      {/* Choose What You Want to Capture & Upload */}
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">
            Choose what you want to capture &amp; upload
          </h2>
          <span className="text-xs text-slate-500">
            Not sure? Start with 01. Browser HAR File
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {METHOD_CARDS.map((card) => {
            const Icon = card.icon;
            const active = selectedMethod === card.id;
            return (
              <button
                key={card.id}
                type="button"
                onClick={() => handleMethodChange(card.id)}
                className={`text-left p-4 rounded-lg border transition-colors flex flex-col justify-between gap-3 ${
                  active
                    ? 'bg-[#0F172A] text-white border-[#0F172A]'
                    : 'bg-white text-slate-900 border-slate-200 hover:border-[#1D4ED8] hover:bg-slate-50/70'
                }`}
              >
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`text-xs font-mono font-semibold ${
                        active ? 'text-slate-300' : 'text-slate-400'
                      }`}
                    >
                      {card.number}
                    </span>
                    <Icon
                      className={`w-4 h-4 shrink-0 ${
                        active ? 'text-white' : 'text-[#1D4ED8]'
                      }`}
                    />
                  </div>
                  <p className="text-sm font-semibold">{card.title}</p>
                  <p
                    className={`text-xs leading-relaxed ${
                      active ? 'text-slate-300' : 'text-slate-600'
                    }`}
                  >
                    {card.subtitle}
                  </p>
                </div>
                <p
                  className={`text-[11px] font-medium ${
                    active ? 'text-slate-300' : 'text-slate-500'
                  }`}
                >
                  {card.difficulty}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Main Split: Interactive Checklist + Direct Upload Action */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Interactive Step-by-Step Instructions */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                {METHOD_CARDS.find((c) => c.id === selectedMethod)?.number}.{' '}
                {METHOD_CARDS.find((c) => c.id === selectedMethod)?.title} — Step-by-Step
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Click any step to check it off as you follow along.
              </p>
            </div>

            <span className="text-xs font-mono tabular-nums text-[#15803D] font-medium">
              {completedCount} / {currentSteps.length} completed
            </span>
          </div>

          {/* Browser selector for HAR */}
          {selectedMethod === 'har' && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-500 font-medium">Your browser:</span>
              <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
                <button
                  type="button"
                  onClick={() => setBrowser('chrome_edge')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                    browser === 'chrome_edge'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Chrome / Edge / Brave
                </button>
                <button
                  type="button"
                  onClick={() => setBrowser('firefox')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                    browser === 'firefox'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Firefox
                </button>
              </div>
            </div>
          )}

          {/* Tool selector for Security Tool Exports */}
          {selectedMethod === 'tools' && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-500 font-medium">Select tool:</span>
              <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
                <button
                  type="button"
                  onClick={() => setToolChoice('zap')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                    toolChoice === 'zap'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  OWASP ZAP
                </button>
                <button
                  type="button"
                  onClick={() => setToolChoice('burp')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                    toolChoice === 'burp'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Burp Suite
                </button>
                <button
                  type="button"
                  onClick={() => setToolChoice('cli')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                    toolChoice === 'cli'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Subfinder / httpx / Katana / Nuclei
                </button>
              </div>
            </div>
          )}

          {/* Numbered Interactive Checklist */}
          <ol className="divide-y divide-slate-100">
            {currentSteps.map((step, index) => {
              const checked = Boolean(completedSteps[step.id]);
              return (
                <li key={step.id} className="py-3.5 first:pt-0 last:pb-0">
                  <div className="flex items-start gap-3">
                    <button
                      type="button"
                      onClick={() => toggleStep(step.id)}
                      aria-label={`Mark step ${index + 1} ${checked ? 'incomplete' : 'complete'}`}
                      className={`mt-0.5 w-5 h-5 rounded border flex items-center justify-center shrink-0 transition-colors ${
                        checked
                          ? 'bg-[#15803D] border-[#15803D] text-white'
                          : 'bg-white border-slate-300 text-slate-500 hover:border-[#1D4ED8]'
                      }`}
                    >
                      {checked ? (
                        <Check className="w-3.5 h-3.5" />
                      ) : (
                        <span className="text-[11px] font-mono font-semibold">{index + 1}</span>
                      )}
                    </button>

                    <div className="min-w-0 flex-1 space-y-1">
                      <button
                        type="button"
                        onClick={() => toggleStep(step.id)}
                        className={`text-left text-sm font-semibold transition-colors ${
                          checked ? 'text-slate-400 line-through' : 'text-slate-900'
                        }`}
                      >
                        {step.title}
                      </button>
                      <p className="text-xs text-slate-600 leading-relaxed">{step.detail}</p>

                      {step.copyable && (
                        <div className="pt-1 flex items-center gap-2">
                          <code className="px-2 py-1 text-xs font-mono bg-slate-50 border border-slate-200 rounded text-slate-800">
                            {step.copyable}
                          </code>
                          <button
                            type="button"
                            onClick={() => void handleCopy(step.copyable!)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:underline"
                          >
                            <Copy className="w-3.5 h-3.5" />
                            <span>{copiedText === step.copyable ? 'Copied' : 'Copy path'}</span>
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>
        </section>

        {/* Right: Direct Upload & Run Box (or Direct Lab Launcher for Dual-Account) */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6 space-y-4">
          {selectedMethod === 'dual_account' ? (
            <div className="space-y-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Ready to Compare Both Accounts?
                </h2>
                <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                  Two-account responses are compared side by side inside the{' '}
                  <strong>Bug Hunting Lab</strong>. Paste Account A and Account B JSON responses into{' '}
                  <strong>Access Control Diff</strong> to detect leaked personal data or missing
                  authorization checks.
                </p>
              </div>

              <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-2 text-xs text-slate-700">
                <p className="font-semibold text-slate-900">What BountyAI checks automatically:</p>
                <p>· Overlapping private fields (emails, billing IDs, phone numbers, tokens)</p>
                <p>· Unexpected HTTP 200 responses returned to a lower-privileged account</p>
                <p>· Safe manual verification steps and one-click promotion to Findings</p>
              </div>

              <div className="space-y-2.5">
                <button
                  type="button"
                  onClick={() => onNavigate('hunting', activeProgram?.id)}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg"
                >
                  <span>Open Access Control Diff in Bug Hunting Lab</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('ai', activeProgram?.id)}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg"
                >
                  <span>Or Paste Raw HTTP into AI Research Center</span>
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleRunUpload} className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">
                    Upload Right Here
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Target: {activeProgram?.name ?? 'Select a program above'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleLoadSample}
                  className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md whitespace-nowrap"
                >
                  Try With Sample File
                </button>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Choose file from your computer (.har up to 250 MB auto-compacted · other exports up to 15 MB)
                </label>
                <label className="flex flex-col items-center justify-center gap-1.5 px-4 py-5 text-xs font-medium text-slate-700 bg-slate-50 hover:bg-slate-100 border border-dashed border-slate-300 rounded-lg cursor-pointer transition-colors">
                  <Upload className="w-5 h-5 text-[#1D4ED8]" />
                  <span>
                    {fileName ? `Selected: ${fileName}` : 'Click to pick your exported file'}
                  </span>
                  <span className="text-[11px] font-normal text-slate-500">
                    Accepts {METHOD_CARDS.find((c) => c.id === selectedMethod)?.accepts}
                  </span>
                  <input
                    type="file"
                    accept=".har,.json,.js,.mjs,.txt,.ndjson,.log"
                    onChange={(e) => void handleFileChange(e)}
                    className="hidden"
                  />
                </label>
                {compactionNotice && (
                  <p className="mt-2 text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded-md px-3 py-2">
                    {compactionNotice}
                  </p>
                )}
              </div>

              {selectedMethod === 'javascript' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Base Origin (your website URL for relative JS paths)
                  </label>
                  <input
                    type="text"
                    value={baseOrigin}
                    onChange={(e) => setBaseOrigin(e.target.value)}
                    placeholder="https://yourdomain.com"
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Or paste the file contents directly
                </label>
                <textarea
                  rows={5}
                  value={rawContent}
                  onChange={(e) => setRawContent(e.target.value)}
                  placeholder="Paste HAR JSON, OpenAPI JSON, JavaScript bundle code, or tool export lines here..."
                  className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>

              <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={runAgentsWorkflow}
                  onChange={(e) => setRunAgentsWorkflow(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>Run all 8 intelligence agents automatically after upload</span>
              </label>

              <button
                type="submit"
                disabled={uploading || !activeProgram || !rawContent.trim()}
                className="w-full px-4 py-2.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors"
              >
                {uploading ? 'Uploading & Running Auto-Triage...' : 'Upload & Run Auto-Triage'}
              </button>

              <p className="text-[11px] text-slate-500">
                Cookies, bearer tokens, and passwords are automatically redacted before storage.
              </p>

              {uploadError && (
                <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
                  {uploadError}
                </div>
              )}
            </form>
          )}
        </section>
      </div>

      {/* Live Upload Result Banner */}
      {triageResult && (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="w-5 h-5 text-[#15803D] shrink-0 mt-0.5" />
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  Upload Complete · Detected {triageResult.detectedKind.toUpperCase()}
                </h3>
                <p className="mt-0.5 text-slate-600">{triageResult.summary}</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('hunting', activeProgram?.id)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap"
              >
                <span>Open Bug Hunting Lab</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('vulnerabilities', activeProgram?.id)}
                className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg whitespace-nowrap"
              >
                View Findings
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 font-mono tabular-nums">
            <div>
              <p className="text-slate-500 font-sans">Assets Added</p>
              <p className="mt-1 text-lg font-bold text-slate-900">{triageResult.assetsImported}</p>
            </div>
            <div>
              <p className="text-slate-500 font-sans">Endpoints Added</p>
              <p className="mt-1 text-lg font-bold text-slate-900">
                {triageResult.endpointsImported}
              </p>
            </div>
            <div>
              <p className="text-slate-500 font-sans">Findings Added</p>
              <p className="mt-1 text-lg font-bold text-[#B45309]">
                {triageResult.findingsImported}
              </p>
            </div>
            <div>
              <p className="text-slate-500 font-sans">Out-of-Scope Blocked</p>
              <p className="mt-1 text-lg font-bold text-[#B91C1C]">
                {triageResult.rejectedOutOfScope}
              </p>
            </div>
            <div>
              <p className="text-slate-500 font-sans">Agent Tasks Run</p>
              <p className="mt-1 text-lg font-bold text-[#15803D]">
                {triageResult.workflowTasksCompleted}
              </p>
            </div>
          </div>
        </section>
      )}
        </>
      )}
    </div>
  );
};
