import React, { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, HelpCircle, RotateCcw } from 'lucide-react';
import type { NavSection } from './Layout.tsx';

interface BeginnersPlaybookTabProps {
  activeProgramId: string | null;
  activeProgramName: string | null;
  onNavigate: (section: NavSection, programId?: string) => void;
  onSwitchToUpload: () => void;
  onOpenHelp: (prompt?: string) => void;
}

interface PlaybookStage {
  id: string;
  stepNum: string;
  timeEst: string;
  title: string;
  goal: string;
  steps: string[];
  whatItCatches: string;
  primaryAction: {
    label: string;
    section?: NavSection;
    switchToUpload?: boolean;
  };
  helpPrompt: string;
}

const STORAGE_KEY = 'bountyai_playbook_progress_v1';

const PLAYBOOK_STAGES: PlaybookStage[] = [
  {
    id: 'stage-1',
    stepNum: '01',
    timeEst: '2 min',
    title: 'Pick an Authorized Program & Import Scope',
    goal: 'Never guess what you are allowed to test. Load official scope rules first so BountyAI blocks out-of-scope domains automatically.',
    steps: [
      'Open Program Manager and use the "Direct Import from HackerOne / Bugcrowd" card to search public programs and import all in-scope and excluded domains in one click.',
      'Testing your own website or a private invite? Click "New Program", set status to AUTHORIZED, add your exact domain (e.g. *.mysite.com) as ALLOW, and exclude payment/third-party hosts.',
      'Optional: test any URL in Auth Inspector to confirm it is green-lit before touching it.',
    ],
    whatItCatches: 'Prevents accidental out-of-scope testing and auto-flags ambiguous policy clauses.',
    primaryAction: { label: 'Open Program Manager', section: 'programs' },
    helpPrompt: 'Walk me through importing a real HackerOne or Bugcrowd program step by step.',
  },
  {
    id: 'stage-2',
    stepNum: '02',
    timeEst: '1 min',
    title: 'Capture a Baseline Snapshot ("What\'s New")',
    goal: 'Top bounty hunters earn most payouts on newly deployed subdomains and fresh API endpoints before anyone else tests them.',
    steps: [
      'Go to Bug Hunting Lab → "What\'s New (Surface Diff)".',
      'Click "Capture Baseline Snapshot" (for example, label it "Day 1 Sync").',
      'Whenever you re-sync the program next week or drop a fresh recon file, return here to see every newly added +Scope Rule, +Asset, and +Endpoint.',
    ],
    whatItCatches: 'Freshly launched beta hosts, staging APIs, and newly expanded scope rules.',
    primaryAction: { label: 'Open Bug Hunting Lab', section: 'hunting' },
    helpPrompt: 'How do I use Surface Diff snapshots to find newly added targets?',
  },
  {
    id: 'stage-3',
    stepNum: '03',
    timeEst: '5 min',
    title: 'Run Safe Passive Audit & Upload Browser Traffic (.har)',
    goal: 'Populate your real endpoint inventory without running noisy scanners or installing extra hacking tools.',
    steps: [
      'In Quick Audit, enter your authorized URL and run "Safe Passive Live Audit" to check live security headers, cookie flags, CORS, robots.txt, and security.txt.',
      'Open your target site in Chrome/Edge, press F12 → Network tab → check "Preserve log", click through the app for 2 minutes, then right-click → "Save all as HAR with content".',
      'Upload that .har file right inside Capture & Direct Upload (or Quick Audit) — BountyAI automatically redacts tokens, drops out-of-scope hosts, and ranks your highest-risk endpoints.',
    ],
    whatItCatches: 'Missing CSP/HSTS, insecure session cookies, leaky CORS headers, and prioritized API endpoints.',
    primaryAction: { label: 'Go to Capture & Upload Tab', switchToUpload: true },
    helpPrompt: 'How do I record a clean HAR file in Chrome and upload it safely?',
  },
  {
    id: 'stage-4',
    stepNum: '04',
    timeEst: '10 min',
    title: 'Mine Frontend JavaScript, GraphQL Schemas & JWTs',
    goal: 'Uncover hidden endpoints and authorization leads buried inside frontend code, GraphQL schemas, and HTTP responses.',
    steps: [
      'In Chrome DevTools → Sources (or Network → JS), copy a main app bundle and paste it into Bug Hunting Lab → "JS & Shadow API Miner" to extract undocumented API routes, S3/GCS buckets, feature flags, and DOM sinks.',
      'If the app uses GraphQL, paste its Introspection JSON or .graphql schema into Bug Hunting Lab → "GraphQL Analyzer" to flag privileged mutations, object-ID arguments, sensitive fields, and circular nesting.',
      'Copy raw HTTP headers or a Bearer JWT from DevTools into "JWT, CORS & Header Inspector" to check for missing expiry, weak algorithms, reflected origins, and stack-trace leaks.',
    ],
    whatItCatches: 'Shadow admin APIs, DOM XSS / postMessage sinks, GraphQL BFLA/IDOR leads, and JWT/CORS flaws.',
    primaryAction: { label: 'Open Bug Hunting Lab', section: 'hunting' },
    helpPrompt: 'How do I find JavaScript bundles and GraphQL schemas on a real website?',
  },
  {
    id: 'stage-5',
    stepNum: '05',
    timeEst: '15 min',
    title: 'Hunt High-Payout Bugs (IDOR / BOLA & OWASP Checklists)',
    goal: 'Focus your manual testing on the #1 highest-paying bug class in bug bounty: Broken Access Control.',
    steps: [
      'Open Bug Hunting Lab → "Priority & Attack Chains" and pick the top-ranked endpoints containing object IDs (like /invoices/{id}, /users/{id}, /export).',
      'Create two separate test accounts you own (Account A and Account B). Fetch an Account A resource, then replay the exact request with Account B\'s session token.',
      'Paste both raw responses into Bug Hunting Lab → "Access Control Diff (IDOR / BOLA)" — BountyAI compares status codes and JSON fields and flags cross-account leaks.',
      'Work through Bug Hunting Lab → "OWASP Checklists" for each critical endpoint so you never miss Mass Assignment, BFLA, CSRF, or open-redirect checks.',
    ],
    whatItCatches: 'Horizontal IDOR/BOLA, vertical privilege escalation (BFLA), excessive data exposure, and mass assignment.',
    primaryAction: { label: 'Open Bug Hunting Lab', section: 'hunting' },
    helpPrompt: 'How do I safely test for IDOR using two accounts and Access Control Diff?',
  },
  {
    id: 'stage-6',
    stepNum: '06',
    timeEst: '5 min',
    title: 'Confirm Finding, Save Redacted Evidence & Score CVSS',
    goal: 'Every automated lead starts as UNVERIFIED. Confirm reproducibility cleanly before writing a report.',
    steps: [
      'Open Vulnerabilities to inspect your leads, update validation status once manually confirmed, and use the built-in FIRST CVSS v3.1 calculator to score severity accurately.',
      'Save the minimal redacted HTTP request/response in Evidence & Notes (BountyAI masks cookies/tokens automatically and records a SHA-256 fingerprint).',
      'Optional: ask AI Research Center to review your redacted HTTP exchange and suggest clearer remediation or edge cases to double-check.',
    ],
    whatItCatches: 'Eliminates false positives and duplicates before you risk reputation points on HackerOne/Bugcrowd.',
    primaryAction: { label: 'Open Vulnerabilities', section: 'vulnerabilities' },
    helpPrompt: 'How should I verify a finding and score CVSS before reporting it?',
  },
  {
    id: 'stage-7',
    stepNum: '07',
    timeEst: '5 min',
    title: 'Export HackerOne/Bugcrowd Report & Track Your Payout',
    goal: 'Turn confirmed evidence into a clean, triager-friendly submission and track your earnings over time.',
    steps: [
      'Open Reports → "Report Generator", select your confirmed finding, and pick the "HackerOne Ready" or "Bugcrowd + VRT Mapping" template.',
      'Click "Copy Text" or "Download MARKDOWN" and submit it through the program\'s official disclosure portal.',
      'Switch to "Bounty & Submission Tracker" to log your ticket ID, update status (Submitted → Triaged → Resolved), and track total $USD earned and acceptance rate.',
      'Periodically visit Settings → "Download JSON Backup" to keep a verified offline copy of your entire research workspace.',
    ],
    whatItCatches: 'Faster triage turnaround, higher acceptance rates, and organized long-term bounty tracking.',
    primaryAction: { label: 'Open Reports & Tracker', section: 'reports' },
    helpPrompt: 'How do I generate a HackerOne or Bugcrowd VRT report and track my payout?',
  },
];

const BUG_RECIPES: Array<{
  bugClass: string;
  captureWhat: string;
  bountyAiTool: string;
  typicalImpact: string;
}> = [
  {
    bugClass: 'IDOR / Broken Object Level Auth (BOLA)',
    captureWhat: 'Raw responses from Account A & Account B hitting the same resource ID',
    bountyAiTool: 'Bug Hunting Lab → Access Control Diff',
    typicalImpact: 'High – Critical',
  },
  {
    bugClass: 'Privilege Escalation / Admin Role Bypass (BFLA)',
    captureWhat: 'Admin/write endpoints from HAR/JS + GraphQL mutations',
    bountyAiTool: 'Priority & Attack Chains + OWASP Checklists + GraphQL Analyzer',
    typicalImpact: 'High – Critical',
  },
  {
    bugClass: 'Shadow APIs, Exposed Buckets & DOM XSS Sinks',
    captureWhat: 'Frontend .js bundle from Chrome DevTools (Network → JS)',
    bountyAiTool: 'Bug Hunting Lab → JS & Shadow API Miner',
    typicalImpact: 'Medium – High',
  },
  {
    bugClass: 'GraphQL Auth Leaks & Deep Nesting Risks',
    captureWhat: 'GraphQL Introspection JSON or .graphql SDL schema',
    bountyAiTool: 'Bug Hunting Lab → GraphQL Analyzer',
    typicalImpact: 'Medium – High',
  },
  {
    bugClass: 'CORS Reflection, Weak JWTs & Missing Headers',
    captureWhat: 'Target URL (Passive Live Audit) or raw HTTP response + JWT',
    bountyAiTool: 'Quick Audit + JWT, CORS & Header Inspector',
    typicalImpact: 'Low – High',
  },
  {
    bugClass: 'Brand-New Subdomains & Unwatched Endpoints',
    captureWhat: 'Weekly HackerOne/Bugcrowd sync + fresh Subfinder/HAR import',
    bountyAiTool: 'Bug Hunting Lab → What\'s New (Surface Diff)',
    typicalImpact: 'First-mover edge',
  },
];

export const BeginnersPlaybookTab: React.FC<BeginnersPlaybookTabProps> = ({
  activeProgramId,
  activeProgramName,
  onNavigate,
  onSwitchToUpload,
  onOpenHelp,
}) => {
  const [completed, setCompleted] = useState<Record<string, boolean>>(() => {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      return saved ? (JSON.parse(saved) as Record<string, boolean>) : {};
    } catch {
      return {};
    }
  });

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(completed));
    } catch {
      // Ignore storage quota issues in restricted browser contexts
    }
  }, [completed]);

  const toggleStage = (id: string) => {
    setCompleted((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const resetProgress = () => {
    setCompleted({});
  };

  const doneCount = PLAYBOOK_STAGES.filter((s) => completed[s.id]).length;
  const pct = Math.round((doneCount / PLAYBOOK_STAGES.length) * 100);

  return (
    <div className="space-y-6">
      {/* Honest 30-Second Overview + Progress */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-2 max-w-3xl">
            <h2 className="text-lg font-semibold text-slate-900">
              Complete Beginner&apos;s Playbook: From First Target to First Payout
            </h2>
            <p className="text-sm text-slate-600">
              Follow these 7 stages in order to run a real, authorized bug hunt on{' '}
              <strong className="text-slate-900">
                {activeProgramName ?? 'your selected program'}
              </strong>
              . BountyAI handles scope safety, passive header/CORS/cookie checks, JS &amp; GraphQL
              mining, dual-account IDOR diffing, OWASP checklists, and HackerOne/Bugcrowd report
              drafting — while keeping you safely in control of every test.
            </p>
          </div>

          <div className="flex flex-col items-start lg:items-end gap-2 shrink-0 min-w-[200px]">
            <div className="flex items-center gap-3">
              <span className="text-xs font-mono tabular-nums font-semibold text-slate-900">
                {doneCount} / {PLAYBOOK_STAGES.length} stages ({pct}%)
              </span>
              {doneCount > 0 && (
                <button
                  type="button"
                  onClick={resetProgress}
                  className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-800 whitespace-nowrap"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Reset</span>
                </button>
              )}
            </div>
            <div className="w-full lg:w-52 h-2 bg-slate-100 rounded-full overflow-hidden">
              <div
                className="h-full bg-[#0F172A] transition-all duration-200"
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>
        </div>

        {/* Honest Expectation Split */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-4 border-t border-slate-100 text-xs">
          <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-1.5">
            <p className="font-semibold text-slate-900">What BountyAI Finds &amp; Automates</p>
            <p className="text-slate-600 leading-relaxed">
              Live passive checks (CSP, HSTS, CORS, cookies, robots.txt/security.txt), automatic
              HAR/OpenAPI/scanner triage, hidden API &amp; DOM sink extraction from JS bundles,
              GraphQL auth/IDOR/nesting analysis, side-by-side dual-account IDOR diffing, risk
              ranking, surface diffing, and HackerOne/Bugcrowd VRT report generation.
            </p>
          </div>
          <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-1.5">
            <p className="font-semibold text-slate-900">What You Do Manually (Safely)</p>
            <p className="text-slate-600 leading-relaxed">
              Browse the authorized target in your browser (or Burp/ZAP), log into test accounts
              you own, export `.har`/`.js`/schema files, manually verify high-risk leads before
              marking them Confirmed, and submit your final report through the program&apos;s portal.
              BountyAI never runs destructive attacks or unauthorized scanners.
            </p>
          </div>
        </div>
      </section>

      {/* 7-Stage Step-by-Step Cards */}
      <div className="space-y-4">
        {PLAYBOOK_STAGES.map((stage) => {
          const isDone = Boolean(completed[stage.id]);
          return (
            <section
              key={stage.id}
              className={`bg-white border rounded-lg p-6 transition-colors ${
                isDone ? 'border-emerald-200 bg-emerald-50/20' : 'border-slate-200'
              }`}
            >
              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                <div className="flex items-start gap-3.5 min-w-0">
                  <button
                    type="button"
                    onClick={() => toggleStage(stage.id)}
                    aria-label={`Mark stage ${stage.stepNum} as ${isDone ? 'incomplete' : 'complete'}`}
                    className={`mt-0.5 w-6 h-6 rounded-full border flex items-center justify-center shrink-0 transition-colors ${
                      isDone
                        ? 'bg-[#15803D] border-[#15803D] text-white'
                        : 'bg-white border-slate-300 text-transparent hover:border-slate-500'
                    }`}
                  >
                    <CheckCircle2 className="w-4 h-4" />
                  </button>

                  <div className="space-y-2.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-mono font-semibold text-[#1D4ED8]">
                        STAGE {stage.stepNum}
                      </span>
                      <span aria-hidden="true" className="text-slate-300">
                        ·
                      </span>
                      <span className="text-xs font-mono text-slate-500">{stage.timeEst}</span>
                      {isDone && (
                        <>
                          <span aria-hidden="true" className="text-slate-300">
                            ·
                          </span>
                          <span className="text-xs font-medium text-[#15803D]">Completed</span>
                        </>
                      )}
                    </div>

                    <h3 className="text-base font-semibold text-slate-900">{stage.title}</h3>
                    <p className="text-xs text-slate-600">{stage.goal}</p>

                    <ol className="space-y-1.5 text-xs text-slate-800 list-decimal list-inside pt-1">
                      {stage.steps.map((s, idx) => (
                        <li key={idx} className="leading-relaxed">
                          {s}
                        </li>
                      ))}
                    </ol>

                    <p className="text-xs text-slate-600 pt-1">
                      <strong className="text-slate-900">What this catches: </strong>
                      {stage.whatItCatches}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap lg:flex-col items-stretch gap-2 shrink-0 lg:w-52">
                  <button
                    type="button"
                    onClick={() => {
                      if (stage.primaryAction.switchToUpload) {
                        onSwitchToUpload();
                      } else if (stage.primaryAction.section) {
                        onNavigate(stage.primaryAction.section, activeProgramId ?? undefined);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                  >
                    <span>{stage.primaryAction.label}</span>
                    <ArrowRight className="w-3.5 h-3.5 shrink-0" />
                  </button>

                  <button
                    type="button"
                    onClick={() => onOpenHelp(stage.helpPrompt)}
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-[#1D4ED8] bg-white hover:bg-slate-50 border border-slate-200 rounded-md whitespace-nowrap"
                  >
                    <HelpCircle className="w-3.5 h-3.5 shrink-0" />
                    <span>Ask Help Agent</span>
                  </button>
                </div>
              </div>
            </section>
          );
        })}
      </div>

      {/* Bug-Class Quick Reference Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            Which Bug Are You Hunting? Quick Recipe Map
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Match the vulnerability class you want to test to the exact file to capture and tool to
            run in BountyAI.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3">Bug Class</th>
                <th className="px-5 py-3">What to Capture</th>
                <th className="px-5 py-3">Tool in BountyAI</th>
                <th className="px-5 py-3">Typical Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {BUG_RECIPES.map((row) => (
                <tr key={row.bugClass}>
                  <td className="px-5 py-3 font-medium text-slate-900">{row.bugClass}</td>
                  <td className="px-5 py-3 text-slate-600">{row.captureWhat}</td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-800">
                    {row.bountyAiTool}
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-700 whitespace-nowrap">
                    {row.typicalImpact}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Golden Rules & Shortcuts */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-slate-900">
            3 Golden Rules for Staying Safe &amp; Getting Paid
          </h3>
          <ul className="space-y-1.5 text-slate-600 list-disc list-inside">
            <li>Only test domains explicitly listed in the program&apos;s in-scope policy.</li>
            <li>
              Always test IDOR and access-control checks using{' '}
              <strong className="text-slate-900">two accounts you own</strong> — never access real
              customers&apos; data.
            </li>
            <li>
              Stop as soon as you prove impact, redact session secrets, and report clearly with
              reproduction steps.
            </li>
          </ul>
        </div>
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-slate-900">Productivity Shortcuts</h3>
          <ul className="space-y-1.5 text-slate-600 list-disc list-inside">
            <li>
              Press <span className="font-mono text-slate-900">Ctrl+K</span> (or{' '}
              <span className="font-mono text-slate-900">⌘K</span>) anywhere to search across all
              programs, endpoints, findings, and submissions.
            </li>
            <li>
              Toggle <strong className="text-slate-900">Simple View</strong> in the top-left sidebar
              to focus only on core tools while learning.
            </li>
            <li>
              Click <strong className="text-slate-900">Help Agent</strong> on any page if you get
              stuck — it automatically sees which screen and program you are on.
            </li>
          </ul>
        </div>
      </section>
    </div>
  );
};
