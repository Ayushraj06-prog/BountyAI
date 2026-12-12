import React, { useEffect, useRef, useState } from 'react';
import { ArrowRight, HelpCircle, Send, Trash2, X } from 'lucide-react';
import type { AiProviderType, HelpAskResponse, ProgramSummary } from '../shared/types.ts';
import type { NavSection } from './Layout.tsx';
import { api } from '../lib/api.ts';

interface HelpAgentDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  currentSection: NavSection;
  activeProgram: ProgramSummary | null;
  onNavigate: (section: NavSection) => void;
  initialPrompt?: string | null;
  onConsumeInitialPrompt?: () => void;
}

interface DrawerEntry {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  structured?: HelpAskResponse;
}

export const PAGE_HELP_CONTENT: Record<
  NavSection,
  { title: string; simpleTip: string; quickQuestions: string[] }
> = {
  overview: {
    title: 'Overview Dashboard',
    simpleTip:
      'Start here: follow the 5 numbered Quick Start steps to go from setting scope to finding bugs and exporting a report.',
    quickQuestions: [
      'I am new to bug bounties. Walk me through how to use BountyAI step by step.',
      'What should I do first to find real bugs safely?',
      'How do I try out the platform with sample data right now?',
    ],
  },
  quick_audit: {
    title: 'Quick Audit & Auto-Triage',
    simpleTip:
      'Drop any HAR, OpenAPI, JS, or tool export file to run the entire pipeline in one click, or run a read-only passive security check on an authorized URL.',
    quickQuestions: [
      'How do I export a HAR file from Chrome or Firefox DevTools to upload here?',
      'What does the Safe Passive Live Audit check on my website?',
      'Why was my URL blocked by the Authorization Engine?',
    ],
  },
  upload_guide: {
    title: 'Capture & Upload Guide',
    simpleTip:
      'Pick any file type (Browser HAR, OpenAPI JSON, JS bundle, Two-Account responses, or ZAP/Burp/CLI exports), check off each capture step, and upload directly from this page.',
    quickQuestions: [
      'Which file is the easiest to export first if I have never done security testing?',
      'My HAR upload blocked some URLs as out of scope — how do I allow my domain?',
      'How do I export a Traditional JSON Report from OWASP ZAP?',
    ],
  },
  programs: {
    title: 'Program Manager',
    simpleTip:
      'Add the bug bounty program you are authorized to test and paste its written rules here so BountyAI keeps you in scope.',
    quickQuestions: [
      'Why is my program stuck in DRAFT and how do I authorize it?',
      'How do I set up a safe local practice lab like OWASP Juice Shop?',
      'What do rate limits and request budgets do here?',
    ],
  },
  scope: {
    title: 'Scope Studio',
    simpleTip:
      'Paste a program policy to auto-extract allowed domains and exclusions, or add exact rules manually so you never test out-of-scope targets.',
    quickQuestions: [
      'How do wildcard scope rules like *.example.com work?',
      'What are ambiguity flags and how do I resolve them?',
      'What happens if a domain matches both an ALLOW and an EXCLUDE rule?',
    ],
  },
  authorization: {
    title: 'Auth Inspector',
    simpleTip:
      'Before testing any URL or redirect chain, paste it here to verify it is allowed and safe from SSRF or out-of-scope redirects.',
    quickQuestions: [
      'Why was my target URL denied by the Authorization Engine?',
      'How does redirect-chain checking protect me?',
      'How do I test a local lab URL without disabling cloud metadata blocks?',
    ],
  },
  assets: {
    title: 'Asset Intelligence',
    simpleTip:
      'Paste outputs from Subfinder, Amass, httpx, DNS, or CT logs (or click Load Sample) to map subdomains, tech stacks, and the Attack-Surface Graph.',
    quickQuestions: [
      'Which tool output should I import first and how do I read the graph?',
      'Why were some domains rejected during my asset import?',
      'How do I spot interesting subdomains from the inventory?',
    ],
  },
  endpoints: {
    title: 'Endpoints & APIs',
    simpleTip:
      'Import Katana crawls, Burp/ZAP exports, HAR files, or OpenAPI specs to map parameters, login routes, and sensitive API fields.',
    quickQuestions: [
      'How do I import an OpenAPI spec or Burp export here?',
      'What does "Object-Ref Risk" mean on an API endpoint?',
      'Where should I go after importing endpoints to hunt for bugs?',
    ],
  },
  hunting: {
    title: 'Bug Hunting Lab',
    simpleTip:
      'Use these 4 passive analyzers to find real bugs: rank your highest-risk endpoints, compare two test accounts for IDOR, audit JWT/CORS/headers, or mine JS bundles.',
    quickQuestions: [
      'How do I use the Access Control Diff tool to check for an IDOR step by step?',
      'What is a Shadow API and why does it often have bugs?',
      'How do I inspect a captured HTTP response and JWT for security flaws?',
    ],
  },
  vulnerabilities: {
    title: 'Vulnerabilities',
    simpleTip:
      'Review imported scanner alerts and promoted leads, inspect false-positive checks, score CVSS v3.1, and mark findings Confirmed only after you manually verify them.',
    quickQuestions: [
      'Why are newly imported findings always marked UNVERIFIED?',
      'How do I calculate a fair CVSS v3.1 score for my finding?',
      'How do I send a finding to the AI Research Center or Report Generator?',
    ],
  },
  ai: {
    title: 'AI Research Center',
    simpleTip:
      'Paste an HTTP request/response or pick a finding to get deep technical reasoning. Secrets like tokens and cookies are redacted automatically before AI analysis.',
    quickQuestions: [
      'What should I paste here to get the most helpful bug analysis?',
      'Are my cookies and bearer tokens safe when using Cloud AI?',
      'How do I switch between Cloud AI (Gemini) and Local Ollama?',
    ],
  },
  agents: {
    title: 'Agent Control',
    simpleTip:
      'Click "Run Full Intelligence Workflow" to have all 8 specialized agents audit your program, graph, endpoints, findings, and evidence automatically.',
    quickQuestions: [
      'What happens when I click Run Full Intelligence Workflow?',
      'How do human approval pauses and task cancellation work?',
      'Which agent should I run after importing new data?',
    ],
  },
  evidence: {
    title: 'Evidence & Notes',
    simpleTip:
      'Save redacted HTTP captures (automatically SHA-256 hashed to prevent duplicates) and keep structured research notes tied to your findings.',
    quickQuestions: [
      'What evidence makes a bug bounty report easy for triagers to accept?',
      'How does automatic credential redaction work when saving captures?',
      'How do I link saved evidence to a vulnerability report?',
    ],
  },
  reports: {
    title: 'Reports',
    simpleTip:
      'Pick any finding and export a clean, submission-ready Markdown, HTML, or JSON vulnerability report with reproduction steps and CWE/CVSS details.',
    quickQuestions: [
      'Which export format should I pick for HackerOne or Bugcrowd?',
      'How do I write clear reproduction steps and impact statements?',
      'Why does the report show UNVERIFIED status?',
    ],
  },
  audit: {
    title: 'Approvals & Audit',
    simpleTip:
      'Approve or reject pending review items (like ambiguous policy text) and inspect the complete log of every authorization check and action.',
    quickQuestions: [
      'Why do I have a pending approval request and how do I clear it?',
      'What actions are recorded in the audit ledger?',
    ],
  },
  settings: {
    title: 'Settings',
    simpleTip:
      'Check whether Cloud AI or Local Ollama is ready and verify that redaction and prompt-injection protections are active.',
    quickQuestions: [
      'How do I use Local Ollama instead of Cloud AI?',
      'Why is there no API key input box in Settings?',
    ],
  },
  architecture: {
    title: 'Architecture Plan',
    simpleTip:
      'View the complete system architecture, database schema design, and safety invariants powering BountyAI.',
    quickQuestions: [
      'Explain how BountyAI keeps testing safe and authorized.',
      'How do the 8 specialized agents work together?',
    ],
  },
};

export const HelpAgentDrawer: React.FC<HelpAgentDrawerProps> = ({
  isOpen,
  onClose,
  currentSection,
  activeProgram,
  onNavigate,
  initialPrompt,
  onConsumeInitialPrompt,
}) => {
  const [messages, setMessages] = useState<DrawerEntry[]>([]);
  const [input, setInput] = useState('');
  const [provider, setProvider] = useState<AiProviderType>('gemini');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollEndRef = useRef<HTMLDivElement | null>(null);

  const pageGuide = PAGE_HELP_CONTENT[currentSection] ?? PAGE_HELP_CONTENT.overview;

  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, onClose]);

  useEffect(() => {
    scrollEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  const sendQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || loading) return;

    const userEntry: DrawerEntry = {
      id: `u_${Date.now()}`,
      role: 'user',
      content: trimmed,
    };

    const historyForApi = messages.slice(-6).map((m) => ({
      role: m.role,
      content: m.content,
    }));

    setMessages((prev) => [...prev, userEntry]);
    setInput('');
    setLoading(true);
    setError(null);

    try {
      const reply = await api.askHelpAgent({
        question: trimmed,
        currentSection,
        programId: activeProgram?.id,
        provider,
        history: historyForApi,
      });

      const assistantEntry: DrawerEntry = {
        id: `a_${Date.now()}`,
        role: 'assistant',
        content: reply.answer,
        structured: reply,
      };
      setMessages((prev) => [...prev, assistantEntry]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Help Agent could not respond right now.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen && initialPrompt) {
      void sendQuestion(initialPrompt);
      onConsumeInitialPrompt?.();
    }
  }, [isOpen, initialPrompt]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/20">
      <div className="fixed inset-0" onClick={onClose} aria-hidden="true" />
      <aside
        role="dialog"
        aria-label="BountyAI Help Agent"
        className="relative z-10 w-full max-w-[440px] h-full bg-white border-l border-slate-200 flex flex-col"
      >
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <HelpCircle className="w-5 h-5 text-[#1D4ED8] shrink-0" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-900 truncate">BountyAI Help Agent</h2>
              <p className="text-xs text-slate-500 truncate">
                Helping on: {pageGuide.title}
                {activeProgram ? ` · ${activeProgram.name}` : ''}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <select
              aria-label="Help Agent AI Backend"
              value={provider}
              onChange={(e) => setProvider(e.target.value as AiProviderType)}
              className="px-2 py-1 text-[11px] font-mono border border-slate-200 rounded bg-white text-slate-700"
            >
              <option value="gemini">Cloud AI</option>
              <option value="ollama">Local Ollama</option>
            </select>
            {messages.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setMessages([]);
                  setError(null);
                }}
                title="Clear conversation"
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Help Agent"
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Context Banner + Messages */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {/* Plain-English Guide for Current Page */}
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-3">
            <div>
              <p className="text-xs font-semibold text-slate-900">
                Quick Guide: {pageGuide.title}
              </p>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">{pageGuide.simpleTip}</p>
            </div>

            <div className="space-y-1.5">
              <p className="text-[11px] font-medium text-slate-500">
                Stuck? Click a question to ask:
              </p>
              <div className="flex flex-col gap-1.5">
                {pageGuide.quickQuestions.map((q) => (
                  <button
                    key={q}
                    type="button"
                    disabled={loading}
                    onClick={() => void sendQuestion(q)}
                    className="text-left px-3 py-2 text-xs text-slate-700 bg-white hover:bg-slate-100 border border-slate-200 rounded-md transition-colors disabled:opacity-50"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Conversation Thread */}
          {messages.map((msg) => (
            <div
              key={msg.id}
              className={`space-y-2.5 ${
                msg.role === 'user' ? 'pl-8' : 'pr-2'
              }`}
            >
              <div
                className={`p-3.5 rounded-lg text-xs leading-relaxed ${
                  msg.role === 'user'
                    ? 'bg-[#0F172A] text-white'
                    : 'bg-white border border-slate-200 text-slate-800 space-y-3'
                }`}
              >
                <p className="whitespace-pre-line">{msg.content}</p>

                {msg.structured && msg.structured.stepByStep.length > 0 && (
                  <div className="pt-2 border-t border-slate-100">
                    <p className="font-semibold text-slate-900 mb-1.5">Step-by-step:</p>
                    <ol className="list-decimal pl-4 space-y-1 text-slate-700">
                      {msg.structured.stepByStep.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ol>
                  </div>
                )}

                {msg.structured?.suggestedNavigation && (
                  <div className="pt-2 border-t border-slate-100">
                    <button
                      type="button"
                      onClick={() => {
                        onNavigate(msg.structured!.suggestedNavigation!.section as NavSection);
                        onClose();
                      }}
                      className="w-full flex items-center justify-between gap-2 px-3 py-2 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md transition-colors"
                    >
                      <span className="truncate">
                        Open {msg.structured.suggestedNavigation.label}
                      </span>
                      <ArrowRight className="w-3.5 h-3.5 shrink-0" />
                    </button>
                    <p className="mt-1 text-[11px] text-slate-500">
                      {msg.structured.suggestedNavigation.reason}
                    </p>
                  </div>
                )}

                {msg.structured && msg.structured.followUpQuestions.length > 0 && (
                  <div className="pt-2 border-t border-slate-100 space-y-1">
                    <p className="text-[11px] font-medium text-slate-500">Ask next:</p>
                    {msg.structured.followUpQuestions.map((fq, idx) => (
                      <button
                        key={idx}
                        type="button"
                        disabled={loading}
                        onClick={() => void sendQuestion(fq)}
                        className="block w-full text-left text-[11px] text-[#1D4ED8] hover:underline py-0.5 disabled:opacity-50"
                      >
                        {fq}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}

          {loading && (
            <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-500">
              Help Agent is thinking...
            </div>
          )}

          {error && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
              {error}
            </div>
          )}

          <div ref={scrollEndRef} />
        </div>

        {/* Input Form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void sendQuestion(input);
          }}
          className="p-4 border-t border-slate-200 bg-white shrink-0"
        >
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask anything — e.g. How do I test for IDOR?"
              className="flex-1 px-3 py-2 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            />
            <button
              type="submit"
              disabled={loading || input.trim().length < 2}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg shrink-0"
            >
              <Send className="w-3.5 h-3.5" />
              <span>Ask</span>
            </button>
          </div>
          <p className="mt-1.5 text-[11px] text-slate-400">
            Tokens &amp; cookies are automatically redacted before asking the AI.
          </p>
        </form>
      </aside>
    </div>
  );
};
