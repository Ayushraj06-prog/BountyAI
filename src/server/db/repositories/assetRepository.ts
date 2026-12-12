import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AssetRecord,
  DomainRecord,
  HostRecord,
  TechnologyRecord,
} from '../../../shared/types.ts';

interface AssetRow {
  id: string;
  program_id: string;
  asset_type: string;
  identifier: string;
  normalized_identifier: string;
  source_tool: string;
  status: string;
  metadata_json: string;
  first_seen_at: string;
  last_seen_at: string;
}

interface TechRow {
  id: string;
  asset_id: string;
  name: string;
  category: string;
  version: string;
  confidence: number;
  detected_by: string;
  created_at: string;
}

interface HostRow {
  id: string;
  program_id: string;
  asset_id: string | null;
  ip_address: string;
  hostname: string;
  ports_json: string;
  http_metadata_json: string;
  created_at: string;
}

interface DomainRow {
  id: string;
  program_id: string;
  asset_id: string | null;
  fqdn: string;
  apex_domain: string;
  dns_records_json: string;
  ct_log_source: string;
  created_at: string;
}

export class AssetRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public createScanSession(programId: string, sessionName: string, sessionType = 'IMPORT'): string {
    const id = `sess_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO scan_sessions (id, program_id, session_name, session_type, status, requests_used, started_at, ended_at)
         VALUES (?, ?, ?, ?, 'COMPLETED', 0, ?, ?)`,
      )
      .run(id, programId, sessionName, sessionType, now, now);
    return id;
  }

  public upsertAsset(input: {
    programId: string;
    assetType: string;
    identifier: string;
    normalizedIdentifier: string;
    sourceTool: string;
    metadata?: Record<string, unknown>;
  }): { assetId: string; isDuplicate: boolean } {
    const existing = this.db
      .prepare(
        `SELECT id, asset_type, metadata_json FROM assets
         WHERE program_id = ? AND normalized_identifier = ?
         LIMIT 1`,
      )
      .get(input.programId, input.normalizedIdentifier) as
      | { id: string; asset_type: string; metadata_json: string }
      | undefined;

    const now = new Date().toISOString();

    if (existing) {
      const merged = {
        ...(JSON.parse(existing.metadata_json || '{}') as Record<string, unknown>),
        ...(input.metadata ?? {}),
      };
      const nextType =
        input.assetType === 'WEB_SERVICE' || existing.asset_type === 'WEB_SERVICE'
          ? 'WEB_SERVICE'
          : existing.asset_type;
      this.db
        .prepare('UPDATE assets SET asset_type = ?, metadata_json = ?, last_seen_at = ? WHERE id = ?')
        .run(nextType, JSON.stringify(merged), now, existing.id);
      return { assetId: existing.id, isDuplicate: true };
    }

    const id = `ast_${crypto.randomBytes(6).toString('hex')}`;
    this.db
      .prepare(
        `INSERT INTO assets (
          id, program_id, asset_type, identifier, normalized_identifier,
          source_tool, status, metadata_json, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.assetType,
        input.identifier,
        input.normalizedIdentifier,
        input.sourceTool,
        JSON.stringify(input.metadata ?? {}),
        now,
        now,
      );

    return { assetId: id, isDuplicate: false };
  }

  public upsertDomain(input: {
    programId: string;
    assetId: string;
    fqdn: string;
    apexDomain: string;
    dnsRecords?: Record<string, string[]>;
    ctLogSource?: string;
  }): void {
    const existing = this.db
      .prepare('SELECT id, dns_records_json, ct_log_source FROM domains WHERE program_id = ? AND fqdn = ?')
      .get(input.programId, input.fqdn) as
      | { id: string; dns_records_json: string; ct_log_source: string }
      | undefined;

    if (existing) {
      const mergedDns = {
        ...(JSON.parse(existing.dns_records_json || '{}') as Record<string, string[]>),
        ...(input.dnsRecords ?? {}),
      };
      this.db
        .prepare('UPDATE domains SET dns_records_json = ?, ct_log_source = ? WHERE id = ?')
        .run(
          JSON.stringify(mergedDns),
          input.ctLogSource || existing.ct_log_source,
          existing.id,
        );
      return;
    }

    const id = `dom_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO domains (id, program_id, asset_id, fqdn, apex_domain, dns_records_json, ct_log_source, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.assetId,
        input.fqdn,
        input.apexDomain,
        JSON.stringify(input.dnsRecords ?? {}),
        input.ctLogSource ?? '',
        now,
      );
  }

  public upsertHost(input: {
    programId: string;
    assetId: string;
    ipAddress: string;
    hostname: string;
    ports?: number[];
    httpMetadata?: Record<string, unknown>;
  }): void {
    const existing = this.db
      .prepare('SELECT id, ports_json, http_metadata_json FROM hosts WHERE program_id = ? AND ip_address = ? AND hostname = ?')
      .get(input.programId, input.ipAddress, input.hostname) as
      | { id: string; ports_json: string; http_metadata_json: string }
      | undefined;

    if (existing) {
      const mergedPorts = Array.from(
        new Set([
          ...(JSON.parse(existing.ports_json || '[]') as number[]),
          ...(input.ports ?? []),
        ]),
      ).sort((a, b) => a - b);
      const mergedMeta = {
        ...(JSON.parse(existing.http_metadata_json || '{}') as Record<string, unknown>),
        ...(input.httpMetadata ?? {}),
      };
      this.db
        .prepare('UPDATE hosts SET ports_json = ?, http_metadata_json = ? WHERE id = ?')
        .run(JSON.stringify(mergedPorts), JSON.stringify(mergedMeta), existing.id);
      return;
    }

    const id = `hst_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO hosts (id, program_id, asset_id, ip_address, hostname, ports_json, http_metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.assetId,
        input.ipAddress,
        input.hostname,
        JSON.stringify(input.ports ?? []),
        JSON.stringify(input.httpMetadata ?? {}),
        now,
      );
  }

  public addTechnology(input: {
    assetId: string;
    name: string;
    category: string;
    version?: string;
    confidence?: number;
    detectedBy?: string;
  }): boolean {
    const existing = this.db
      .prepare('SELECT id FROM technologies WHERE asset_id = ? AND LOWER(name) = LOWER(?)')
      .get(input.assetId, input.name);
    if (existing) return false;

    const id = `tec_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO technologies (id, asset_id, name, category, version, confidence, detected_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.assetId,
        input.name.trim(),
        input.category.trim(),
        (input.version ?? '').trim(),
        input.confidence ?? 0.85,
        input.detectedBy ?? 'httpx',
        now,
      );
    return true;
  }

  public listAssets(programId?: string): AssetRecord[] {
    const rows = programId
      ? (this.db
          .prepare('SELECT * FROM assets WHERE program_id = ? ORDER BY last_seen_at DESC')
          .all(programId) as unknown as AssetRow[])
      : (this.db
          .prepare('SELECT * FROM assets ORDER BY last_seen_at DESC LIMIT 300')
          .all() as unknown as AssetRow[]);

    return rows.map((row) => {
      const techs = this.db
        .prepare('SELECT * FROM technologies WHERE asset_id = ? ORDER BY name ASC')
        .all(row.id) as unknown as TechRow[];
      const hosts = this.db
        .prepare('SELECT * FROM hosts WHERE asset_id = ? ORDER BY ip_address ASC')
        .all(row.id) as unknown as HostRow[];

      return {
        id: row.id,
        programId: row.program_id,
        assetType: row.asset_type,
        identifier: row.identifier,
        normalizedIdentifier: row.normalized_identifier,
        sourceTool: row.source_tool,
        status: row.status,
        metadata: JSON.parse(row.metadata_json || '{}') as Record<string, unknown>,
        firstSeenAt: row.first_seen_at,
        lastSeenAt: row.last_seen_at,
        technologies: techs.map((t) => ({
          id: t.id,
          assetId: t.asset_id,
          name: t.name,
          category: t.category,
          version: t.version,
          confidence: t.confidence,
          detectedBy: t.detected_by,
          createdAt: t.created_at,
        })),
        hosts: hosts.map((h) => ({
          id: h.id,
          programId: h.program_id,
          assetId: h.asset_id,
          ipAddress: h.ip_address,
          hostname: h.hostname,
          ports: JSON.parse(h.ports_json || '[]') as number[],
          httpMetadata: JSON.parse(h.http_metadata_json || '{}') as Record<string, unknown>,
          createdAt: h.created_at,
        })),
      };
    });
  }

  public listDomains(programId: string): DomainRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM domains WHERE program_id = ? ORDER BY fqdn ASC')
      .all(programId) as unknown as DomainRow[];
    return rows.map((r) => ({
      id: r.id,
      programId: r.program_id,
      assetId: r.asset_id,
      fqdn: r.fqdn,
      apexDomain: r.apex_domain,
      dnsRecords: JSON.parse(r.dns_records_json || '{}') as Record<string, string[]>,
      ctLogSource: r.ct_log_source,
      createdAt: r.created_at,
    }));
  }

  public findAssetIdByHost(programId: string, host: string): string | null {
    const clean = host.trim().toLowerCase().replace(/\.$/, '');
    const row = this.db
      .prepare('SELECT id FROM assets WHERE program_id = ? AND normalized_identifier = ? LIMIT 1')
      .get(programId, clean) as { id: string } | undefined;
    return row?.id ?? null;
  }

  public countAll(): number {
    const row = this.db.prepare('SELECT COUNT(*) AS count FROM assets').get() as { count: number };
    return row.count ?? 0;
  }

  public listTechnologiesForAsset(assetId: string): TechnologyRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM technologies WHERE asset_id = ?')
      .all(assetId) as unknown as TechRow[];
    return rows.map((t) => ({
      id: t.id,
      assetId: t.asset_id,
      name: t.name,
      category: t.category,
      version: t.version,
      confidence: t.confidence,
      detectedBy: t.detected_by,
      createdAt: t.created_at,
    }));
  }
}
