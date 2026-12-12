import net from 'node:net';
import type {
  AssetImportFormat,
  AssetImportResult,
  AttackSurfaceGraph,
  GraphEdge,
  GraphNode,
} from '../../shared/types.ts';
import type { AssetRepository } from '../db/repositories/assetRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EndpointRepository } from '../db/repositories/endpointRepository.ts';
import type { FindingRepository } from '../db/repositories/findingRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import type { AuthorizationEngine } from '../security/authorizationEngine.ts';

interface NormalizedDiscoveryItem {
  target: string;
  hostname: string;
  assetType: 'SUBDOMAIN' | 'WEB_SERVICE' | 'IP_HOST';
  ips: string[];
  ports: number[];
  dnsRecords: Record<string, string[]>;
  technologies: Array<{ name: string; category: string; version?: string }>;
  httpMetadata: Record<string, unknown>;
  ctLogSource?: string;
}

const TECH_CATEGORY_MAP: Array<[RegExp, string]> = [
  [/nginx|apache|caddy|envoy|iis|cloudflare|akamai|fastly/i, 'Web Server / Edge'],
  [/react|next\.?js|vue|angular|svelte|nuxt|tailwind/i, 'Frontend Framework'],
  [/express|fastapi|django|flask|rails|spring|laravel|asp\.net|node\.?js|go/i, 'Backend Framework'],
  [/graphql|swagger|openapi|grpc|kong|apigee/i, 'API Gateway / Layer'],
  [/auth0|okta|keycloak|cognito|oauth|jwt/i, 'Identity & Auth'],
  [/postgres|mysql|redis|mongodb|elastic|sqlite/i, 'Data Store'],
  [/aws|gcp|azure|kubernetes|docker|s3|cloudfront/i, 'Cloud Infrastructure'],
];

function classifyTechCategory(name: string): string {
  for (const [pattern, category] of TECH_CATEGORY_MAP) {
    if (pattern.test(name)) return category;
  }
  return 'Application Stack';
}

function parseTechEntry(raw: string): { name: string; category: string; version?: string } {
  const cleaned = raw.trim();
  const colonIdx = cleaned.indexOf(':');
  const slashIdx = cleaned.indexOf('/');
  const splitIdx = colonIdx > 0 ? colonIdx : slashIdx > 0 ? slashIdx : -1;
  const name = splitIdx > 0 ? cleaned.slice(0, splitIdx).trim() : cleaned;
  const version = splitIdx > 0 ? cleaned.slice(splitIdx + 1).trim() : '';
  return {
    name,
    category: classifyTechCategory(name),
    version,
  };
}

function extractApexDomain(fqdn: string): string {
  const parts = fqdn.toLowerCase().replace(/\.$/, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
}

function parseHostAndPort(raw: string): { hostname: string; port?: number; isUrl: boolean } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const hostname = u.hostname.toLowerCase().replace(/\.$/, '');
      const port = u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80;
      return { hostname, port, isUrl: true };
    } catch {
      return null;
    }
  }
  const clean = trimmed.toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
  if (!clean || /\s/.test(clean)) return null;
  return { hostname: clean, isUrl: false };
}

function parseDiscoveryPayload(format: AssetImportFormat, rawContent: string): NormalizedDiscoveryItem[] {
  const items: NormalizedDiscoveryItem[] = [];
  const trimmed = rawContent.trim();
  if (!trimmed) return items;

  // Try parsing full JSON array first (e.g., CT logs JSON array or httpx JSON array)
  if (trimmed.startsWith('[')) {
    try {
      const arr = JSON.parse(trimmed) as Array<Record<string, unknown>>;
      for (const obj of arr) {
        const extracted = extractFromJsonObject(format, obj);
        if (extracted) items.push(...extracted);
      }
      return items;
    } catch {
      // fall through to line-by-line parsing
    }
  }

  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (const line of lines) {
    if (line.startsWith('#')) continue;

    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        const extracted = extractFromJsonObject(format, obj);
        if (extracted) items.push(...extracted);
        continue;
      } catch {
        // treat as plain line below
      }
    }

    if (format === 'dns') {
      // Format: "api.acmecloud.example A 198.51.100.10" or "api.acmecloud.example CNAME edge.acmecloud.example"
      const parts = line.split(/\s+/);
      if (parts.length >= 3) {
        const host = parts[0].toLowerCase().replace(/\.$/, '');
        const rtype = parts[1].toUpperCase();
        const rval = parts.slice(2).join(' ').replace(/\.$/, '');
        const ips = (rtype === 'A' || rtype === 'AAAA') && net.isIP(rval) !== 0 ? [rval] : [];
        items.push({
          target: host,
          hostname: host,
          assetType: 'SUBDOMAIN',
          ips,
          ports: [],
          dnsRecords: { [rtype]: [rval] },
          technologies: [],
          httpMetadata: {},
        });
        continue;
      }
    }

    // Plain host/URL line (Subfinder, Amass plain output, httpx text, CT line)
    const token = line.split(/\s+/)[0];
    const parsed = parseHostAndPort(token);
    if (!parsed) continue;

    // Extract inline httpx bracket annotations like [200] [Nginx,React]
    const bracketMatches = [...line.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1]);
    const techs: Array<{ name: string; category: string; version?: string }> = [];
    const httpMeta: Record<string, unknown> = {};
    for (const content of bracketMatches) {
      if (/^\d{3}$/.test(content)) {
        httpMeta.statusCode = Number(content);
      } else if (content.includes(',') || /^[A-Za-z][A-Za-z0-9.\-_:/ ]+$/.test(content)) {
        for (const piece of content.split(',')) {
          const t = piece.trim();
          if (t && !/^\d+$/.test(t)) techs.push(parseTechEntry(t));
        }
      }
    }

    items.push({
      target: parsed.isUrl ? token : parsed.hostname,
      hostname: parsed.hostname,
      assetType: parsed.isUrl ? 'WEB_SERVICE' : net.isIP(parsed.hostname) !== 0 ? 'IP_HOST' : 'SUBDOMAIN',
      ips: net.isIP(parsed.hostname) !== 0 ? [parsed.hostname] : [],
      ports: parsed.port ? [parsed.port] : [],
      dnsRecords: {},
      technologies: techs,
      httpMetadata: httpMeta,
      ctLogSource: format === 'ct_logs' ? 'crt.sh' : undefined,
    });
  }

  return items;
}

function extractFromJsonObject(
  format: AssetImportFormat,
  obj: Record<string, unknown>,
): NormalizedDiscoveryItem[] | null {
  // CT log entries often contain name_value with newline-separated SANs
  if (typeof obj.name_value === 'string') {
    const sans = obj.name_value
      .split(/\r?\n/)
      .map((s) => s.trim().replace(/^\*\./, ''))
      .filter(Boolean);
    return sans.map((host) => ({
      target: host,
      hostname: host.toLowerCase(),
      assetType: 'SUBDOMAIN',
      ips: [],
      ports: [],
      dnsRecords: {},
      technologies: [],
      httpMetadata: {},
      ctLogSource: String(obj.issuer_name ?? 'certificate-transparency'),
    }));
  }

  const rawTarget = String(obj.url ?? obj.host ?? obj.name ?? obj.domain ?? obj.input ?? '').trim();
  const parsed = parseHostAndPort(rawTarget);
  if (!parsed) return null;

  const ips: string[] = [];
  if (typeof obj.ip === 'string' && net.isIP(obj.ip) !== 0) ips.push(obj.ip);
  if (Array.isArray(obj.a)) {
    for (const v of obj.a) if (typeof v === 'string' && net.isIP(v) !== 0) ips.push(v);
  }
  if (Array.isArray(obj.addresses)) {
    for (const addr of obj.addresses) {
      if (typeof addr === 'string' && net.isIP(addr) !== 0) ips.push(addr);
      if (addr && typeof addr === 'object' && typeof (addr as { ip?: unknown }).ip === 'string') {
        const ip = (addr as { ip: string }).ip;
        if (net.isIP(ip) !== 0) ips.push(ip);
      }
    }
  }

  const rawTechs: string[] = [];
  if (Array.isArray(obj.tech)) rawTechs.push(...obj.tech.map(String));
  if (Array.isArray(obj.technologies)) rawTechs.push(...obj.technologies.map(String));
  if (typeof obj.webserver === 'string' && obj.webserver) rawTechs.push(obj.webserver);
  if (typeof obj.server === 'string' && obj.server) rawTechs.push(obj.server);

  const ports: number[] = [];
  if (parsed.port) ports.push(parsed.port);
  if (typeof obj.port === 'number' || (typeof obj.port === 'string' && /^\d+$/.test(obj.port))) {
    ports.push(Number(obj.port));
  }

  const httpMetadata: Record<string, unknown> = {};
  if (obj.status_code !== undefined) httpMetadata.statusCode = obj.status_code;
  if (obj.statusCode !== undefined) httpMetadata.statusCode = obj.statusCode;
  if (obj.title !== undefined) httpMetadata.title = String(obj.title);
  if (obj.webserver !== undefined) httpMetadata.webserver = String(obj.webserver);
  if (obj.content_type !== undefined) httpMetadata.contentType = String(obj.content_type);
  if (obj.tls !== undefined) httpMetadata.tls = obj.tls;

  const dnsRecords: Record<string, string[]> = {};
  if (ips.length > 0) dnsRecords.A = Array.from(new Set(ips));
  if (Array.isArray(obj.cname)) dnsRecords.CNAME = obj.cname.map(String);

  return [
    {
      target: parsed.isUrl ? rawTarget : parsed.hostname,
      hostname: parsed.hostname,
      assetType:
        format === 'httpx' || parsed.isUrl
          ? 'WEB_SERVICE'
          : net.isIP(parsed.hostname) !== 0
            ? 'IP_HOST'
            : 'SUBDOMAIN',
      ips: Array.from(new Set(ips)),
      ports: Array.from(new Set(ports)),
      dnsRecords,
      technologies: rawTechs.map(parseTechEntry),
      httpMetadata,
      ctLogSource: format === 'ct_logs' ? 'ct_json' : undefined,
    },
  ];
}

export class AssetIntelligenceAgent {
  private readonly programRepo: ProgramRepository;
  private readonly assetRepo: AssetRepository;
  private readonly endpointRepo: EndpointRepository;
  private readonly findingRepo: FindingRepository;
  private readonly authEngine: AuthorizationEngine;
  private readonly auditRepo: AuditRepository;

  constructor(deps: {
    programRepo: ProgramRepository;
    assetRepo: AssetRepository;
    endpointRepo: EndpointRepository;
    findingRepo: FindingRepository;
    authEngine: AuthorizationEngine;
    auditRepo: AuditRepository;
  }) {
    this.programRepo = deps.programRepo;
    this.assetRepo = deps.assetRepo;
    this.endpointRepo = deps.endpointRepo;
    this.findingRepo = deps.findingRepo;
    this.authEngine = deps.authEngine;
    this.auditRepo = deps.auditRepo;
  }

  public importDiscoveryOutput(
    programId: string,
    format: AssetImportFormat,
    rawContent: string,
    actorId = 'usr_lead_01',
  ): AssetImportResult {
    const program = this.programRepo.getById(programId);
    if (!program) {
      throw new Error(`Program "${programId}" not found.`);
    }

    const sessionId = this.assetRepo.createScanSession(programId, `${format.toUpperCase()} Import`);
    const parsedItems = parseDiscoveryPayload(format, rawContent);

    let importedCount = 0;
    let duplicateCount = 0;
    let rejectedOutOfScopeCount = 0;
    let technologiesDetected = 0;
    const rejectedTargets: Array<{ target: string; reason: string }> = [];

    for (const item of parsedItems) {
      // Mandatory Phase 1 Authorization Gate before storing any asset
      const auth = this.authEngine.evaluate({
        programId,
        target: item.target,
        resolvedIps: item.ips,
        consumeBudget: false,
        actorId,
      });

      if (!auth.allowed) {
        rejectedOutOfScopeCount += 1;
        rejectedTargets.push({ target: item.target, reason: auth.reason });
        continue;
      }

      const { assetId, isDuplicate } = this.assetRepo.upsertAsset({
        programId,
        assetType: item.assetType,
        identifier: item.target,
        normalizedIdentifier: item.hostname,
        sourceTool: format,
        metadata: {
          httpMetadata: item.httpMetadata,
          ports: item.ports,
          sessionId,
        },
      });

      if (isDuplicate) duplicateCount += 1;
      else importedCount += 1;

      if (net.isIP(item.hostname) === 0) {
        this.assetRepo.upsertDomain({
          programId,
          assetId,
          fqdn: item.hostname,
          apexDomain: extractApexDomain(item.hostname),
          dnsRecords: item.dnsRecords,
          ctLogSource: item.ctLogSource,
        });
      }

      for (const ip of item.ips) {
        this.assetRepo.upsertHost({
          programId,
          assetId,
          ipAddress: ip,
          hostname: item.hostname,
          ports: item.ports,
          httpMetadata: item.httpMetadata,
        });
      }

      for (const tech of item.technologies) {
        if (
          this.assetRepo.addTechnology({
            assetId,
            name: tech.name,
            category: tech.category,
            version: tech.version,
            detectedBy: format,
          })
        ) {
          technologiesDetected += 1;
        }
      }
    }

    this.auditRepo.log({
      programId,
      actorId,
      action: 'ASSET_IMPORT_COMPLETED',
      resourceType: 'SCAN_SESSION',
      resourceId: sessionId,
      outcome: 'SUCCESS',
      details: {
        format,
        importedCount,
        duplicateCount,
        rejectedOutOfScopeCount,
        technologiesDetected,
      },
    });

    return {
      sessionId,
      format,
      importedCount,
      duplicateCount,
      rejectedOutOfScopeCount,
      rejectedTargets: rejectedTargets.slice(0, 25),
      technologiesDetected,
    };
  }

  public buildAttackSurfaceGraph(programId: string): AttackSurfaceGraph {
    const program = this.programRepo.getById(programId);
    if (!program) {
      throw new Error(`Program "${programId}" not found.`);
    }

    const nodesMap = new Map<string, GraphNode>();
    const edges: GraphEdge[] = [];
    const edgeSet = new Set<string>();

    const addNode = (node: GraphNode) => {
      if (!nodesMap.has(node.id)) nodesMap.set(node.id, node);
    };
    const addEdge = (source: string, target: string, relation: string) => {
      const key = `${source}|${target}|${relation}`;
      if (!edgeSet.has(key)) {
        edgeSet.add(key);
        edges.push({ source, target, relation });
      }
    };

    const progNodeId = `prog:${program.id}`;
    addNode({
      id: progNodeId,
      label: program.name,
      kind: 'PROGRAM',
      metadata: { status: program.authorizationStatus },
    });

    const domains = this.assetRepo.listDomains(programId);
    const assets = this.assetRepo.listAssets(programId);
    const endpoints = this.endpointRepo.listEndpoints(programId);
    const findings = this.findingRepo.listFindings({ programId });

    for (const dom of domains) {
      const apexId = `apex:${dom.apexDomain}`;
      addNode({ id: apexId, label: dom.apexDomain, kind: 'APEX_DOMAIN' });
      addEdge(progNodeId, apexId, 'AUTHORIZES');

      const subId = `sub:${dom.fqdn}`;
      addNode({
        id: subId,
        label: dom.fqdn,
        kind: 'SUBDOMAIN',
        metadata: { dnsRecords: dom.dnsRecords, ctLogSource: dom.ctLogSource },
      });
      if (dom.fqdn !== dom.apexDomain) {
        addEdge(apexId, subId, 'HAS_SUBDOMAIN');
      }
    }

    for (const asset of assets) {
      const assetNodeId = `sub:${asset.normalizedIdentifier}`;
      if (!nodesMap.has(assetNodeId)) {
        addNode({
          id: assetNodeId,
          label: asset.normalizedIdentifier,
          kind: 'SUBDOMAIN',
          metadata: { sourceTool: asset.sourceTool },
        });
        addEdge(progNodeId, assetNodeId, 'OWNS_ASSET');
      }

      for (const host of asset.hosts) {
        const ipNodeId = `ip:${host.ipAddress}`;
        addNode({
          id: ipNodeId,
          label: host.ipAddress,
          kind: 'HOST_IP',
          metadata: { ports: host.ports },
        });
        addEdge(assetNodeId, ipNodeId, 'RESOLVES_TO');
      }

      for (const tech of asset.technologies) {
        const techNodeId = `tech:${tech.name.toLowerCase()}`;
        addNode({
          id: techNodeId,
          label: tech.version ? `${tech.name} ${tech.version}` : tech.name,
          kind: 'TECHNOLOGY',
          metadata: { category: tech.category },
        });
        addEdge(assetNodeId, techNodeId, 'RUNS_TECH');
      }
    }

    for (const ep of endpoints.slice(0, 40)) {
      const epNodeId = `ep:${ep.id}`;
      addNode({
        id: epNodeId,
        label: `${ep.httpMethod} ${ep.pathPattern}`,
        kind: 'ENDPOINT',
        metadata: { isAuthRoute: ep.isAuthRoute, params: ep.queryParams },
      });
      try {
        const host = new URL(ep.url).hostname.toLowerCase();
        const hostNodeId = `sub:${host}`;
        if (nodesMap.has(hostNodeId)) {
          addEdge(hostNodeId, epNodeId, 'EXPOSES');
        } else {
          addEdge(progNodeId, epNodeId, 'EXPOSES');
        }
      } catch {
        addEdge(progNodeId, epNodeId, 'EXPOSES');
      }
    }

    for (const f of findings.slice(0, 30)) {
      const fNodeId = `find:${f.id}`;
      addNode({
        id: fNodeId,
        label: `[${f.severity}] ${f.title}`,
        kind: 'FINDING',
        metadata: { status: f.validationStatus, epistemic: f.epistemicStatus },
      });
      if (f.endpointId && nodesMap.has(`ep:${f.endpointId}`)) {
        addEdge(`ep:${f.endpointId}`, fNodeId, 'HAS_POTENTIAL_FINDING');
      } else {
        addEdge(progNodeId, fNodeId, 'HAS_POTENTIAL_FINDING');
      }
    }

    return {
      programId,
      nodes: Array.from(nodesMap.values()),
      edges,
    };
  }
}
