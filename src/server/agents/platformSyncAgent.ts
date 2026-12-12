import net from 'node:net';
import type {
  BountyPlatformId,
  PlatformCatalogItem,
  PlatformImportRequest,
  PlatformImportResult,
  PlatformSearchResponse,
  Program,
  ScopeRuleAction,
  ScopeRuleType,
} from '../../shared/types.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import type { CentralOrchestrator } from '../orchestrator/centralOrchestrator.ts';
import { parseCidr } from '../security/ipUtils.ts';
import {
  normalizeDomain,
  normalizeUrlPrefix,
  normalizeWildcardDomain,
} from '../security/scopeParser.ts';
import type { ProgramService } from '../services/programService.ts';

const ALLOWED_EXTERNAL_HOSTS = new Set([
  'raw.githubusercontent.com',
  'api.hackerone.com',
]);

const H1_CATALOG_URL =
  'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json';
const BC_CATALOG_URL =
  'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json';

const HANDLE_RE = /^[a-z0-9][a-z0-9._-]{0,99}$/i;
const CACHE_TTL_MS = 15 * 60 * 1000;
const FETCH_TIMEOUT_MS = 15_000;
const MAX_CATALOG_BYTES = 40 * 1024 * 1024;

interface RawH1Target {
  asset_identifier?: string;
  asset_type?: string;
  eligible_for_bounty?: boolean;
  eligible_for_submission?: boolean;
  instruction?: string;
  max_severity?: string;
}

interface RawH1Program {
  handle?: string;
  name?: string;
  url?: string;
  website?: string;
  offers_bounties?: boolean;
  offers_swag?: boolean;
  managed_program?: boolean;
  submission_state?: string;
  response_efficiency_percentage?: number | null;
  targets?: {
    in_scope?: RawH1Target[];
    out_of_scope?: RawH1Target[];
  };
}

interface RawBcTarget {
  type?: string;
  target?: string;
  uri?: string;
  name?: string;
  ipAddress?: string;
}

interface RawBcProgram {
  name?: string;
  url?: string;
  allows_disclosure?: boolean;
  managed_by_bugcrowd?: boolean;
  safe_harbor?: string;
  max_payout?: number | null;
  targets?: {
    in_scope?: RawBcTarget[];
    out_of_scope?: RawBcTarget[];
  };
}

export interface NormalizedPlatformTarget {
  identifier: string;
  assetType: string;
  inScope: boolean;
  eligibleForBounty: boolean | null;
  instruction: string;
}

export interface NormalizedPlatformProgram {
  platform: BountyPlatformId;
  handle: string;
  name: string;
  url: string;
  website: string;
  offersBounties: boolean;
  maxPayout: number | null;
  safeHarbor: string;
  submissionState: string;
  description: string;
  targets: NormalizedPlatformTarget[];
}

export type PlatformFetcher = (
  url: string,
  headers?: Record<string, string>,
) => Promise<{ ok: boolean; status: number; text: string }>;

function assertSafePlatformUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS platform endpoints are permitted.');
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_EXTERNAL_HOSTS.has(host)) {
    throw new Error(`Outbound fetch blocked: host "${host}" is not an allowlisted platform source.`);
  }
  return parsed;
}

async function defaultSafePlatformFetch(
  url: string,
  extraHeaders?: Record<string, string>,
): Promise<{ ok: boolean; status: number; text: string }> {
  const safeUrl = assertSafePlatformUrl(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    const resp = await fetch(safeUrl.toString(), {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'BountyAI-ProgramIntelligenceAgent/1.0',
        ...(extraHeaders ?? {}),
      },
    });

    if (resp.status >= 300 && resp.status < 400) {
      throw new Error(`Unexpected redirect (${resp.status}) from platform endpoint.`);
    }

    const contentLength = Number(resp.headers.get('content-length') ?? '0');
    if (contentLength > MAX_CATALOG_BYTES) {
      throw new Error('Platform feed exceeded maximum allowed size.');
    }

    const text = await resp.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_CATALOG_BYTES) {
      throw new Error('Platform feed exceeded maximum allowed size.');
    }

    return { ok: resp.ok, status: resp.status, text };
  } finally {
    clearTimeout(timer);
  }
}

export function extractHandleAndPlatform(
  input: string,
  fallbackPlatform: BountyPlatformId,
): { platform: BountyPlatformId; handle: string } {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Enter a HackerOne or Bugcrowd program handle or URL.');
  }

  if (/^https?:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Invalid program URL format.');
    }
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const segments = parsed.pathname
      .split('/')
      .map((s) => s.trim())
      .filter(Boolean);

    if (host === 'hackerone.com') {
      const handle = segments[0] ?? '';
      if (!HANDLE_RE.test(handle)) {
        throw new Error('Could not extract a valid HackerOne program handle from that URL.');
      }
      return { platform: 'hackerone', handle: handle.toLowerCase() };
    }

    if (host === 'bugcrowd.com') {
      const handle =
        segments[0]?.toLowerCase() === 'engagements' ? (segments[1] ?? '') : (segments[0] ?? '');
      if (!HANDLE_RE.test(handle)) {
        throw new Error('Could not extract a valid Bugcrowd engagement slug from that URL.');
      }
      return { platform: 'bugcrowd', handle: handle.toLowerCase() };
    }

    throw new Error('URL must point to hackerone.com or bugcrowd.com.');
  }

  const cleaned = trimmed.replace(/^@/, '').replace(/^\/+|\/+$/g, '');
  if (!HANDLE_RE.test(cleaned)) {
    throw new Error(
      'Program handle may only contain letters, numbers, dots, underscores, and hyphens.',
    );
  }

  return { platform: fallbackPlatform, handle: cleaned.toLowerCase() };
}

function extractBugcrowdHandleFromUrl(url: string): string {
  try {
    const parsed = new URL(url);
    const segments = parsed.pathname.split('/').filter(Boolean);
    const slug =
      segments[0]?.toLowerCase() === 'engagements' ? (segments[1] ?? '') : (segments[0] ?? '');
    return slug.toLowerCase();
  } catch {
    return url.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  }
}

function sanitizeOfficialUrl(rawUrl: string | undefined, platform: BountyPlatformId): string {
  if (!rawUrl) return '';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (platform === 'hackerone' && host !== 'hackerone.com') return '';
    if (platform === 'bugcrowd' && host !== 'bugcrowd.com') return '';
    return parsed.toString();
  } catch {
    return '';
  }
}

export function classifyTargetToScopeRule(
  rawIdentifier: string,
  rawAssetType = '',
): { ruleType: ScopeRuleType; normalizedPattern: string } | null {
  const cleaned = rawIdentifier
    .trim()
    .replace(/^`+|`+$/g, '')
    .replace(/\s+\(.*\)$/, '')
    .trim();
  if (!cleaned) return null;

  const upperType = rawAssetType.toUpperCase();
  // Skip explicitly non-network asset types (mobile binaries, source repos, hardware, executables)
  if (
    /APPLE_STORE|GOOGLE_PLAY|WINDOWS_APP|SOURCE_CODE|HARDWARE|DOWNLOADABLE_EXECUTABLES|SMART_CONTRACT|ANDROID|IOS/.test(
      upperType,
    ) &&
    !/^https?:\/\//i.test(cleaned) &&
    !cleaned.startsWith('*.')
  ) {
    return null;
  }

  // Handle wildcard URLs like https://*.example.com or http://*.example.com/*
  const wildcardUrlMatch = cleaned.match(/^https?:\/\/(\*\.[a-z0-9.-]+)(?:\/.*)?$/i);
  if (wildcardUrlMatch) {
    const wc = normalizeWildcardDomain(wildcardUrlMatch[1]);
    if (wc) return { ruleType: 'WILDCARD_DOMAIN', normalizedPattern: wc };
  }

  // Handle trailing wildcard path on URL like https://api.example.com/v2/*
  if (/^https?:\/\//i.test(cleaned)) {
    const withoutWildcardSuffix = cleaned.replace(/\*+$/, '');
    const urlNorm = normalizeUrlPrefix(withoutWildcardSuffix);
    if (urlNorm) {
      const parsed = new URL(urlNorm);
      // If root path and no custom port, prefer DOMAIN / API_HOST so subdomain/HTTP checks work cleanly
      if (parsed.pathname === '/' && !parsed.port) {
        const domain = normalizeDomain(parsed.hostname);
        if (domain) {
          const isApi =
            upperType.includes('API') ||
            domain.startsWith('api.') ||
            domain.includes('.api.') ||
            domain.includes('-api.');
          return { ruleType: isApi ? 'API_HOST' : 'DOMAIN', normalizedPattern: domain };
        }
      }
      return { ruleType: 'URL_PREFIX', normalizedPattern: urlNorm };
    }
    return null;
  }

  // Wildcard domain like *.example.com or *.example.com/path
  if (cleaned.startsWith('*.')) {
    const hostOnly = cleaned.split('/')[0].split(':')[0];
    const wc = normalizeWildcardDomain(hostOnly);
    if (wc) return { ruleType: 'WILDCARD_DOMAIN', normalizedPattern: wc };
    return null;
  }

  // IP or CIDR
  if (cleaned.includes('/') || net.isIP(cleaned) !== 0) {
    const cidr = parseCidr(cleaned);
    if (cidr) return { ruleType: 'IP_CIDR', normalizedPattern: cidr.normalized };
  }

  // Bare host with path e.g. app.example.com/api/v1
  if (cleaned.includes('/') && !cleaned.includes(' ')) {
    const asUrl = normalizeUrlPrefix(`https://${cleaned.replace(/\*+$/, '')}`);
    if (asUrl) return { ruleType: 'URL_PREFIX', normalizedPattern: asUrl };
  }

  // Bare domain (strip optional port)
  const hostNoPort = cleaned.replace(/:\d+$/, '');
  const domain = normalizeDomain(hostNoPort);
  if (domain && domain.includes('.')) {
    const isApi =
      upperType.includes('API') ||
      domain.startsWith('api.') ||
      domain.includes('.api.') ||
      domain.includes('-api.');
    return { ruleType: isApi ? 'API_HOST' : 'DOMAIN', normalizedPattern: domain };
  }

  return null;
}

function normalizeH1Program(raw: RawH1Program): NormalizedPlatformProgram | null {
  const handle = (raw.handle ?? '').trim().toLowerCase();
  const name = (raw.name ?? handle).trim();
  if (!handle || !name) return null;

  const targets: NormalizedPlatformTarget[] = [];
  for (const t of raw.targets?.in_scope ?? []) {
    const id = (t.asset_identifier ?? '').trim();
    if (!id) continue;
    targets.push({
      identifier: id,
      assetType: (t.asset_type ?? 'URL').trim(),
      inScope: t.eligible_for_submission !== false,
      eligibleForBounty: typeof t.eligible_for_bounty === 'boolean' ? t.eligible_for_bounty : null,
      instruction: (t.instruction ?? '').trim(),
    });
  }
  for (const t of raw.targets?.out_of_scope ?? []) {
    const id = (t.asset_identifier ?? '').trim();
    if (!id) continue;
    targets.push({
      identifier: id,
      assetType: (t.asset_type ?? 'URL').trim(),
      inScope: false,
      eligibleForBounty: false,
      instruction: (t.instruction ?? '').trim(),
    });
  }

  const offersBounties = Boolean(raw.offers_bounties);
  const submissionState = (raw.submission_state ?? 'open').trim();
  const url = sanitizeOfficialUrl(raw.url ?? `https://hackerone.com/${handle}`, 'hackerone');

  return {
    platform: 'hackerone',
    handle,
    name,
    url,
    website: (raw.website ?? '').trim(),
    offersBounties,
    maxPayout: null,
    safeHarbor: raw.managed_program ? 'HackerOne Managed' : 'Standard',
    submissionState,
    description: `Imported from HackerOne (@${handle}). ${offersBounties ? 'Paid bug bounty program.' : 'Vulnerability Disclosure Program (VDP).'} Submission state: ${submissionState}.`,
    targets,
  };
}

function normalizeBcProgram(raw: RawBcProgram): NormalizedPlatformProgram | null {
  const name = (raw.name ?? '').trim();
  const url = sanitizeOfficialUrl(raw.url, 'bugcrowd');
  if (!name || !url) return null;
  const handle = extractBugcrowdHandleFromUrl(url);

  const targets: NormalizedPlatformTarget[] = [];
  for (const t of raw.targets?.in_scope ?? []) {
    const id = (t.uri || t.target || t.ipAddress || t.name || '').trim();
    if (!id) continue;
    targets.push({
      identifier: id,
      assetType: (t.type ?? 'website').trim(),
      inScope: true,
      eligibleForBounty: (raw.max_payout ?? 0) > 0,
      instruction: t.name && t.name !== id ? t.name.trim() : '',
    });
  }
  for (const t of raw.targets?.out_of_scope ?? []) {
    const id = (t.uri || t.target || t.ipAddress || t.name || '').trim();
    if (!id) continue;
    targets.push({
      identifier: id,
      assetType: (t.type ?? 'website').trim(),
      inScope: false,
      eligibleForBounty: false,
      instruction: t.name && t.name !== id ? t.name.trim() : '',
    });
  }

  const maxPayout = typeof raw.max_payout === 'number' && raw.max_payout > 0 ? raw.max_payout : null;
  const offersBounties = maxPayout !== null;
  const safeHarbor = (raw.safe_harbor ?? 'unspecified').trim();

  return {
    platform: 'bugcrowd',
    handle,
    name,
    url,
    website: '',
    offersBounties,
    maxPayout,
    safeHarbor,
    submissionState: 'open',
    description: `Imported from Bugcrowd (${handle}). ${maxPayout ? `Up to $${maxPayout.toLocaleString()} max payout.` : 'Vulnerability Disclosure Program (VDP).'} Safe harbor: ${safeHarbor}.`,
    targets,
  };
}

function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cells.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

/**
 * Parses official HackerOne CSV scope exports, HackerOne Burp Suite JSON scope exports,
 * or Bugcrowd JSON/CSV target exports for private invite-only programs.
 */
export function parsePlatformScopeExport(
  platform: BountyPlatformId,
  rawContent: string,
  programNameOverride?: string,
  fileName?: string,
): NormalizedPlatformProgram {
  const trimmed = rawContent.trim();
  if (!trimmed) {
    throw new Error('Export file content is empty.');
  }

  const fallbackName =
    programNameOverride?.trim() ||
    (fileName ? fileName.replace(/\.(json|csv|txt)$/i, '').replace(/[_-]+/g, ' ') : '') ||
    `${platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} Imported Program`;

  // 1. JSON format (HackerOne Burp Config, HackerOne API JSON, or Bugcrowd JSON)
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('Invalid JSON export file. Verify the file downloaded cleanly from the platform.');
    }

    const obj = parsed as Record<string, unknown>;

    // 1a. HackerOne Burp Config JSON: { target: { scope: { include: [...], exclude: [...] } } }
    const burpScope = (obj.target as Record<string, unknown> | undefined)?.scope as
      | { include?: Array<Record<string, unknown>>; exclude?: Array<Record<string, unknown>> }
      | undefined;
    if (burpScope && (Array.isArray(burpScope.include) || Array.isArray(burpScope.exclude))) {
      const targets: NormalizedPlatformTarget[] = [];
      const extractBurpHost = (entry: Record<string, unknown>): string => {
        const rawHost = String(entry.host ?? '').trim();
        // Convert simple Burp regexes like ^.*\.example\.com$ or ^api\.example\.com$ back to readable patterns
        return rawHost
          .replace(/^\^/, '')
          .replace(/\$$/, '')
          .replace(/^\.\*\\\./, '*.')
          .replace(/\\\./g, '.')
          .trim();
      };

      for (const inc of burpScope.include ?? []) {
        const host = extractBurpHost(inc);
        if (!host) continue;
        targets.push({
          identifier: host,
          assetType: host.startsWith('*.') ? 'WILDCARD' : 'URL',
          inScope: true,
          eligibleForBounty: true,
          instruction: 'Imported from HackerOne/Bugcrowd Burp Scope JSON',
        });
      }
      for (const exc of burpScope.exclude ?? []) {
        const host = extractBurpHost(exc);
        if (!host) continue;
        targets.push({
          identifier: host,
          assetType: host.startsWith('*.') ? 'WILDCARD' : 'URL',
          inScope: false,
          eligibleForBounty: false,
          instruction: 'Excluded in Burp Scope JSON',
        });
      }

      return {
        platform,
        handle: fallbackName.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        name: fallbackName,
        url: '',
        website: '',
        offersBounties: true,
        maxPayout: null,
        safeHarbor: 'Exported Burp Config',
        submissionState: 'open',
        description: `Imported from ${platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} Burp Suite scope JSON (${targets.length} entries).`,
        targets,
      };
    }

    // 1b. HackerOne / Bugcrowd single program JSON (like bounty-targets-data or H1 API)
    if (platform === 'hackerone' && (obj.targets || obj.relationships)) {
      const normalized = normalizeH1Program(obj as RawH1Program);
      if (normalized) {
        if (programNameOverride?.trim()) normalized.name = programNameOverride.trim();
        return normalized;
      }
    }

    if (platform === 'bugcrowd' && obj.targets) {
      const normalized = normalizeBcProgram({
        ...(obj as RawBcProgram),
        name: programNameOverride?.trim() || (obj.name as string | undefined) || fallbackName,
        url: (obj.url as string | undefined) || 'https://bugcrowd.com/engagements/imported',
      });
      if (normalized) return normalized;
    }

    // 1c. HackerOne v1 API structured_scopes JSON: { data: [{ attributes: { asset_identifier, ... } }] }
    if (Array.isArray(obj.data)) {
      const targets: NormalizedPlatformTarget[] = [];
      for (const item of obj.data as Array<{ attributes?: RawH1Target }>) {
        const attr = item?.attributes;
        if (!attr?.asset_identifier) continue;
        targets.push({
          identifier: attr.asset_identifier.trim(),
          assetType: (attr.asset_type ?? 'URL').trim(),
          inScope: attr.eligible_for_submission !== false,
          eligibleForBounty: typeof attr.eligible_for_bounty === 'boolean' ? attr.eligible_for_bounty : null,
          instruction: (attr.instruction ?? '').trim(),
        });
      }
      if (targets.length > 0) {
        return {
          platform,
          handle: fallbackName.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
          name: fallbackName,
          url: '',
          website: '',
          offersBounties: targets.some((t) => t.eligibleForBounty),
          maxPayout: null,
          safeHarbor: 'API JSON Export',
          submissionState: 'open',
          description: `Imported from official ${platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} JSON export.`,
          targets,
        };
      }
    }

    throw new Error(
      'Unrecognized JSON scope format. Upload a HackerOne CSV, Burp Scope JSON, or Bugcrowd JSON export.',
    );
  }

  // 2. CSV format (HackerOne official "Download CSV" from Scope page, or Bugcrowd CSV)
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    throw new Error('CSV export must include a header row and at least one scope asset row.');
  }

  const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase().replace(/\s+/g, '_'));
  const idIdx = headers.findIndex((h) =>
    ['identifier', 'asset_identifier', 'target', 'uri', 'asset', 'domain', 'url'].includes(h),
  );
  if (idIdx === -1) {
    throw new Error(
      'CSV header must include an identifier column (e.g., identifier, asset_identifier, target, or url).',
    );
  }

  const typeIdx = headers.findIndex((h) => ['asset_type', 'type', 'category'].includes(h));
  const subIdx = headers.findIndex((h) =>
    ['eligible_for_submission', 'in_scope', 'scope', 'status'].includes(h),
  );
  const bountyIdx = headers.findIndex((h) => ['eligible_for_bounty', 'bounty'].includes(h));
  const instrIdx = headers.findIndex((h) =>
    ['instruction', 'instructions', 'notes', 'description', 'name'].includes(h),
  );

  const targets: NormalizedPlatformTarget[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    const cols = parseCsvLine(lines[i]);
    const identifier = (cols[idIdx] ?? '').trim();
    if (!identifier) continue;

    const subVal = subIdx >= 0 ? (cols[subIdx] ?? '').toLowerCase() : 'true';
    const inScope = !(subVal === 'false' || subVal === 'no' || subVal.includes('out'));

    const bountyVal = bountyIdx >= 0 ? (cols[bountyIdx] ?? '').toLowerCase() : '';
    const eligibleForBounty =
      bountyVal === 'true' || bountyVal === 'yes'
        ? true
        : bountyVal === 'false' || bountyVal === 'no'
          ? false
          : null;

    targets.push({
      identifier,
      assetType: typeIdx >= 0 ? (cols[typeIdx] ?? 'URL') : 'URL',
      inScope,
      eligibleForBounty,
      instruction: instrIdx >= 0 ? (cols[instrIdx] ?? '') : '',
    });
  }

  if (targets.length === 0) {
    throw new Error('No scope targets could be extracted from the CSV file.');
  }

  return {
    platform,
    handle: fallbackName.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
    name: fallbackName,
    url: '',
    website: '',
    offersBounties: targets.some((t) => t.eligibleForBounty),
    maxPayout: null,
    safeHarbor: 'CSV Scope Export',
    submissionState: 'open',
    description: `Imported from ${platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} CSV scope export (${targets.length} assets).`,
    targets,
  };
}

export class PlatformSyncAgent {
  private readonly programRepo: ProgramRepository;
  private readonly programService: ProgramService;
  private readonly auditRepo: AuditRepository;
  private readonly orchestrator: CentralOrchestrator;
  private readonly fetcher: PlatformFetcher;

  private catalogCache: {
    loadedAt: number;
    hackerone: NormalizedPlatformProgram[];
    bugcrowd: NormalizedPlatformProgram[];
  } | null = null;

  constructor(deps: {
    programRepo: ProgramRepository;
    programService: ProgramService;
    auditRepo: AuditRepository;
    orchestrator: CentralOrchestrator;
    fetcher?: PlatformFetcher;
  }) {
    this.programRepo = deps.programRepo;
    this.programService = deps.programService;
    this.auditRepo = deps.auditRepo;
    this.orchestrator = deps.orchestrator;
    this.fetcher = deps.fetcher ?? defaultSafePlatformFetch;
  }

  private async ensureCatalogLoaded(forceRefresh = false): Promise<{
    loadedAt: number;
    hackerone: NormalizedPlatformProgram[];
    bugcrowd: NormalizedPlatformProgram[];
  }> {
    if (
      !forceRefresh &&
      this.catalogCache &&
      Date.now() - this.catalogCache.loadedAt < CACHE_TTL_MS
    ) {
      return this.catalogCache;
    }

    const [h1Resp, bcResp] = await Promise.all([
      this.fetcher(H1_CATALOG_URL),
      this.fetcher(BC_CATALOG_URL),
    ]);

    const hackerone: NormalizedPlatformProgram[] = [];
    if (h1Resp.ok) {
      const parsed = JSON.parse(h1Resp.text) as RawH1Program[];
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const norm = normalizeH1Program(item);
          if (norm) hackerone.push(norm);
        }
      }
    }

    const bugcrowd: NormalizedPlatformProgram[] = [];
    if (bcResp.ok) {
      const parsed = JSON.parse(bcResp.text) as RawBcProgram[];
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const norm = normalizeBcProgram(item);
          if (norm) bugcrowd.push(norm);
        }
      }
    }

    if (hackerone.length === 0 && bugcrowd.length === 0) {
      throw new Error(
        'Could not reach HackerOne or Bugcrowd public scope catalogs right now. You can still upload an exported CSV/JSON scope file.',
      );
    }

    this.catalogCache = {
      loadedAt: Date.now(),
      hackerone,
      bugcrowd,
    };
    return this.catalogCache;
  }

  private async fetchFromHackerOneOfficialApi(
    handle: string,
  ): Promise<NormalizedPlatformProgram | null> {
    const user = process.env.HACKERONE_API_USERNAME?.trim();
    const token = process.env.HACKERONE_API_TOKEN?.trim();
    if (!user || !token) return null;

    const authHeader = `Basic ${Buffer.from(`${user}:${token}`).toString('base64')}`;
    const url = `https://api.hackerone.com/v1/hackers/programs/${encodeURIComponent(handle)}`;
    const resp = await this.fetcher(url, { Authorization: authHeader });
    if (!resp.ok) return null;

    const parsed = JSON.parse(resp.text) as {
      attributes?: {
        handle?: string;
        name?: string;
        offers_bounties?: boolean;
        submission_state?: string;
      };
      relationships?: {
        structured_scopes?: {
          data?: Array<{ attributes?: RawH1Target }>;
        };
      };
    };

    const attrs = parsed.attributes;
    if (!attrs?.handle) return null;

    const scopeData = parsed.relationships?.structured_scopes?.data ?? [];
    const targets: NormalizedPlatformTarget[] = [];
    for (const item of scopeData) {
      const t = item.attributes;
      if (!t?.asset_identifier) continue;
      targets.push({
        identifier: t.asset_identifier.trim(),
        assetType: (t.asset_type ?? 'URL').trim(),
        inScope: t.eligible_for_submission !== false,
        eligibleForBounty: typeof t.eligible_for_bounty === 'boolean' ? t.eligible_for_bounty : null,
        instruction: (t.instruction ?? '').trim(),
      });
    }

    return {
      platform: 'hackerone',
      handle: attrs.handle.toLowerCase(),
      name: (attrs.name ?? attrs.handle).trim(),
      url: `https://hackerone.com/${attrs.handle}`,
      website: '',
      offersBounties: Boolean(attrs.offers_bounties),
      maxPayout: null,
      safeHarbor: 'HackerOne API',
      submissionState: attrs.submission_state ?? 'open',
      description: `Synced directly via HackerOne API (@${attrs.handle}).`,
      targets,
    };
  }

  public async searchCatalog(options: {
    platform?: 'all' | BountyPlatformId;
    query?: string;
    bountyOnly?: boolean;
    limit?: number;
  }): Promise<PlatformSearchResponse> {
    const cache = await this.ensureCatalogLoaded();
    const platformFilter = options.platform ?? 'all';
    const q = (options.query ?? '').trim().toLowerCase();
    const limit = Math.min(Math.max(options.limit ?? 30, 1), 100);

    const combined: NormalizedPlatformProgram[] = [
      ...(platformFilter === 'all' || platformFilter === 'hackerone' ? cache.hackerone : []),
      ...(platformFilter === 'all' || platformFilter === 'bugcrowd' ? cache.bugcrowd : []),
    ];

    const filtered = combined.filter((prog) => {
      if (options.bountyOnly && !prog.offersBounties) return false;
      if (!q) return true;
      return (
        prog.name.toLowerCase().includes(q) ||
        prog.handle.toLowerCase().includes(q) ||
        prog.targets.some((t) => t.identifier.toLowerCase().includes(q))
      );
    });

    // Rank exact handle/name matches and paid programs first
    filtered.sort((a, b) => {
      const aExact = q && (a.handle === q || a.name.toLowerCase() === q) ? 1 : 0;
      const bExact = q && (b.handle === q || b.name.toLowerCase() === q) ? 1 : 0;
      if (aExact !== bExact) return bExact - aExact;
      if (a.offersBounties !== b.offersBounties) return a.offersBounties ? -1 : 1;
      const aIn = a.targets.filter((t) => t.inScope).length;
      const bIn = b.targets.filter((t) => t.inScope).length;
      return bIn - aIn;
    });

    const items: PlatformCatalogItem[] = filtered.slice(0, limit).map((prog) => {
      const inScope = prog.targets.filter((t) => t.inScope);
      const outScope = prog.targets.filter((t) => !t.inScope);
      return {
        platform: prog.platform,
        handle: prog.handle,
        name: prog.name,
        url: prog.url,
        website: prog.website,
        offersBounties: prog.offersBounties,
        maxPayout: prog.maxPayout,
        safeHarbor: prog.safeHarbor,
        submissionState: prog.submissionState,
        inScopeCount: inScope.length,
        outOfScopeCount: outScope.length,
        sampleTargets: inScope.slice(0, 4).map((t) => t.identifier),
      };
    });

    return {
      items,
      totalCatalogPrograms: cache.hackerone.length + cache.bugcrowd.length,
      hackeroneCount: cache.hackerone.length,
      bugcrowdCount: cache.bugcrowd.length,
      cachedAt: new Date(cache.loadedAt).toISOString(),
    };
  }

  public async importProgram(
    req: PlatformImportRequest,
    actorId = 'usr_lead_01',
  ): Promise<PlatformImportResult> {
    let resolvedProgram: NormalizedPlatformProgram | null = null;
    let sourceUsed = '';

    if (req.mode === 'export') {
      resolvedProgram = parsePlatformScopeExport(
        req.platform,
        req.rawExportContent ?? '',
        req.programNameOverride,
        req.exportFileName,
      );
      sourceUsed = `${req.platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} Scope Export`;
    } else {
      const { platform, handle } = extractHandleAndPlatform(
        req.handleOrUrl ?? '',
        req.platform,
      );

      // 1. Try HackerOne Official API first when server credentials are configured
      if (platform === 'hackerone') {
        try {
          const viaApi = await this.fetchFromHackerOneOfficialApi(handle);
          if (viaApi) {
            resolvedProgram = viaApi;
            sourceUsed = 'HackerOne Official API';
          }
        } catch {
          // Fall back to public catalog
        }
      }

      // 2. Look up in the live public HackerOne / Bugcrowd catalog
      if (!resolvedProgram) {
        const cache = await this.ensureCatalogLoaded();
        const list = platform === 'hackerone' ? cache.hackerone : cache.bugcrowd;
        const lower = handle.toLowerCase();

        resolvedProgram =
          list.find((p) => p.handle === lower) ??
          list.find((p) => p.name.toLowerCase() === lower) ??
          list.find((p) => p.handle.includes(lower) || p.name.toLowerCase().includes(lower)) ??
          null;
        sourceUsed = `${platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} Live Public Catalog`;
      }

      if (!resolvedProgram) {
        throw new Error(
          `Program "${handle}" was not found in the public ${platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd'} catalog. If it is a private invite-only program, download its CSV or Burp JSON scope file and use the "Private Export File" tab.`,
        );
      }

      if (req.programNameOverride?.trim()) {
        resolvedProgram = { ...resolvedProgram, name: req.programNameOverride.trim() };
      }
    }

    // Create or update the program record
    let program: Program;
    let createdNewProgram = false;

    if (req.existingProgramId) {
      const existing = this.programRepo.getById(req.existingProgramId);
      if (!existing) {
        throw new Error(`Target program "${req.existingProgramId}" not found.`);
      }
      program =
        this.programService.updateProgram(
          existing.id,
          {
            platform: resolvedProgram.platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd',
            safeHarborUrl: resolvedProgram.url || existing.safeHarborUrl,
            ...(req.authorizeImmediately ? { authorizationStatus: 'AUTHORIZED' } : {}),
          },
          actorId,
        ) ?? existing;
    } else {
      program = this.programService.createProgram(
        {
          name: resolvedProgram.name,
          platform: resolvedProgram.platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd',
          description: resolvedProgram.description,
          authorizationStatus: req.authorizeImmediately ? 'AUTHORIZED' : 'DRAFT',
          rateLimitPerMinute: 60,
          requestBudget: 5000,
          allowLocalLab: false,
          safeHarborUrl: resolvedProgram.url,
        },
        actorId,
      );
      createdNewProgram = true;
    }

    // Convert targets into normalized ALLOW / EXCLUDE scope rules
    let allowRulesAdded = 0;
    let excludeRulesAdded = 0;
    let skippedDuplicates = 0;
    const nonNetworkAssetsDocumented: string[] = [];
    const policyLines: string[] = [
      `# ${resolvedProgram.name} (${sourceUsed})`,
      resolvedProgram.url ? `Official Program URL: ${resolvedProgram.url}` : '',
      resolvedProgram.description,
      '',
      'In-Scope Assets:',
    ].filter((line) => line !== undefined);

    const outOfScopeLines: string[] = [];
    const instructionLines: string[] = [];

    for (const target of resolvedProgram.targets) {
      const action: ScopeRuleAction = target.inScope ? 'ALLOW' : 'EXCLUDE';
      const classified = classifyTargetToScopeRule(target.identifier, target.assetType);

      if (target.instruction) {
        instructionLines.push(`- [${target.identifier}] ${target.instruction.replace(/\s+/g, ' ').slice(0, 240)}`);
      }

      if (!classified) {
        nonNetworkAssetsDocumented.push(`${target.identifier} (${target.assetType})`);
        if (target.inScope) {
          policyLines.push(`- [Non-Web ${target.assetType}] ${target.identifier}`);
        } else {
          outOfScopeLines.push(`- [Non-Web ${target.assetType}] ${target.identifier}`);
        }
        continue;
      }

      const noteParts = [
        resolvedProgram.platform === 'hackerone' ? 'HackerOne' : 'Bugcrowd',
        target.assetType,
        target.eligibleForBounty === true
          ? 'Bounty eligible'
          : target.eligibleForBounty === false
            ? 'No bounty / VDP'
            : null,
        target.instruction ? target.instruction.replace(/\s+/g, ' ').slice(0, 120) : null,
      ].filter(Boolean);

      try {
        this.programRepo.addScopeRule({
          programId: program.id,
          action,
          ruleType: classified.ruleType,
          pattern: target.identifier,
          normalizedPattern: classified.normalizedPattern,
          notes: noteParts.join(' · '),
        });
        if (action === 'ALLOW') {
          allowRulesAdded += 1;
          policyLines.push(`- ${classified.normalizedPattern}`);
        } else {
          excludeRulesAdded += 1;
          outOfScopeLines.push(`- ${classified.normalizedPattern}`);
        }
      } catch {
        skippedDuplicates += 1;
      }
    }

    if (outOfScopeLines.length > 0) {
      policyLines.push('', 'Out-of-Scope Exclusions:', ...outOfScopeLines);
    }
    if (instructionLines.length > 0) {
      policyLines.push('', 'Testing Restrictions:', ...instructionLines.slice(0, 25));
    }

    // Save structured Policy vN without duplicating rules already inserted cleanly above
    const policyImport = this.programService.importPolicy(
      program.id,
      policyLines.join('\n'),
      false,
      actorId,
    );

    // Record task execution under ProgramIntelligenceAgent in Multi-Agent Orchestrator
    const task = this.orchestrator.recordExternalAgentTask({
      programId: program.id,
      agentName: 'ProgramIntelligenceAgent',
      taskType: 'IMPORT_PLATFORM_PROGRAM',
      payload: {
        platform: resolvedProgram.platform,
        handle: resolvedProgram.handle,
        mode: req.mode,
      },
      result: {
        sourceUsed,
        allowRulesAdded,
        excludeRulesAdded,
        skippedDuplicates,
        nonNetworkAssetsCount: nonNetworkAssetsDocumented.length,
        ambiguityFlagsCount: policyImport.parsed.ambiguityFlags.length,
      },
    });

    this.auditRepo.log({
      programId: program.id,
      actorId,
      action: 'PLATFORM_PROGRAM_IMPORTED',
      resourceType: 'PROGRAM',
      resourceId: program.id,
      outcome: 'SUCCESS',
      details: {
        platform: resolvedProgram.platform,
        handle: resolvedProgram.handle,
        sourceUsed,
        allowRulesAdded,
        excludeRulesAdded,
        skippedDuplicates,
        nonNetworkAssetsCount: nonNetworkAssetsDocumented.length,
      },
    });

    const refreshed = this.programRepo.getById(program.id) ?? program;
    const summary = `Imported ${resolvedProgram.name} from ${sourceUsed}: ${allowRulesAdded} in-scope ALLOW rule(s), ${excludeRulesAdded} out-of-scope EXCLUDE rule(s), and ${nonNetworkAssetsDocumented.length} non-web asset(s) documented in policy.`;

    return {
      platform: resolvedProgram.platform,
      sourceUsed,
      program: refreshed,
      createdNewProgram,
      allowRulesAdded,
      excludeRulesAdded,
      skippedDuplicates,
      nonNetworkAssetsDocumented,
      ambiguityFlagsCount: policyImport.parsed.ambiguityFlags.length,
      agentTaskId: task.id,
      summary,
    };
  }
}
