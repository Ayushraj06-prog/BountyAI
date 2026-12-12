import React, { useEffect, useRef, useState } from 'react';
import { Search, X } from 'lucide-react';
import type { GlobalSearchResultItem } from '../shared/types.ts';
import type { NavSection } from './Layout.tsx';
import { api } from '../lib/api.ts';

interface CommandSearchModalProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate: (section: NavSection, programId?: string) => void;
}

const KIND_LABELS: Record<GlobalSearchResultItem['kind'], string> = {
  PROGRAM: 'Program',
  SCOPE_RULE: 'Scope Rule',
  ASSET: 'Asset',
  ENDPOINT: 'Endpoint',
  FINDING: 'Finding',
  NOTE: 'Note',
  SUBMISSION: 'Submission',
};

export const CommandSearchModal: React.FC<CommandSearchModalProps> = ({
  isOpen,
  onClose,
  onNavigate,
}) => {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<GlobalSearchResultItem[]>([]);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setSelectedIndex(0);
    setError(null);
    const timer = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 10);
    return () => window.clearTimeout(timer);
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const trimmed = query.trim();
    if (!trimmed) {
      setResults([]);
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);

    const debounce = window.setTimeout(async () => {
      try {
        const res = await api.globalSearch(trimmed, 30);
        if (!cancelled) {
          setResults(res.results);
          setSelectedIndex(0);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Search failed');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }, 150);

    return () => {
      cancelled = true;
      window.clearTimeout(debounce);
    };
  }, [isOpen, query]);

  if (!isOpen) return null;

  const handleSelectItem = (item: GlobalSearchResultItem) => {
    onNavigate(item.targetSection as NavSection, item.programId);
    onClose();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (results.length > 0 ? (prev + 1) % results.length : 0));
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) =>
        results.length > 0 ? (prev - 1 + results.length) % results.length : 0,
      );
      return;
    }
    if (e.key === 'Enter' && results[selectedIndex]) {
      e.preventDefault();
      handleSelectItem(results[selectedIndex]);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/40 flex items-start justify-center pt-20 px-4"
      role="dialog"
      aria-modal="true"
      aria-label="Global workspace search"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl bg-white border border-slate-200 rounded-xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-slate-200">
          <Search className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search programs, scope rules, domains, endpoints, findings, notes, submissions..."
            className="flex-1 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery('')}
              className="text-xs text-slate-400 hover:text-slate-700"
            >
              Clear
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="p-1 text-slate-400 hover:text-slate-700 rounded"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[420px] overflow-y-auto divide-y divide-slate-100">
          {error && <p className="px-4 py-3 text-xs text-[#B91C1C]">{error}</p>}

          {!query.trim() && (
            <div className="px-5 py-8 text-center space-y-1.5">
              <p className="text-sm font-medium text-slate-800">
                Instant Multi-Program Workspace Search
              </p>
              <p className="text-xs text-slate-500">
                Type a domain, API path, CWE ID (e.g. CWE-639), finding title, program name, or
                bounty submission reference.
              </p>
            </div>
          )}

          {query.trim() && loading && results.length === 0 && (
            <div className="px-5 py-6 text-xs text-slate-500 text-center">Searching workspace...</div>
          )}

          {query.trim() && !loading && results.length === 0 && (
            <div className="px-5 py-6 text-xs text-slate-500 text-center">
              No matches found for &ldquo;{query.trim()}&rdquo;.
            </div>
          )}

          {results.map((item, idx) => (
            <button
              key={`${item.kind}-${item.id}`}
              type="button"
              onClick={() => handleSelectItem(item)}
              onMouseEnter={() => setSelectedIndex(idx)}
              className={`w-full text-left px-4 py-3 flex items-center justify-between gap-4 transition-colors ${
                idx === selectedIndex ? 'bg-slate-100' : 'hover:bg-slate-50'
              }`}
            >
              <div className="min-w-0">
                <p className="text-xs font-mono text-slate-500">
                  {KIND_LABELS[item.kind]} · {item.programName}
                </p>
                <p className="text-sm font-medium text-slate-900 truncate mt-0.5">{item.title}</p>
                <p className="text-xs text-slate-500 truncate mt-0.5">{item.subtitle}</p>
              </div>
              <span className="text-[11px] font-mono text-slate-400 shrink-0">Enter</span>
            </button>
          ))}
        </div>

        <div className="px-4 py-2.5 bg-slate-50 border-t border-slate-200 flex items-center justify-between text-[11px] text-slate-500 font-mono">
          <span>↑↓ Navigate · Enter Open · Esc Close</span>
          <span className="tabular-nums">{results.length} results</span>
        </div>
      </div>
    </div>
  );
};
