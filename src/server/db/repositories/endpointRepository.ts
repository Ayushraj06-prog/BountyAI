import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { ApiEndpointRecord, EndpointRecord } from '../../../shared/types.ts';

interface EndpointRow {
  id: string;
  program_id: string;
  asset_id: string | null;
  url: string;
  http_method: string;
  path_pattern: string;
  query_params_json: string;
  form_fields_json: string;
  is_auth_route: number;
  source_tool: string;
  created_at: string;
}

interface ApiEndpointRow {
  id: string;
  program_id: string;
  endpoint_id: string | null;
  spec_version: string;
  operation_id: string;
  request_schema_json: string;
  response_schema_json: string;
  sensitive_fields_json: string;
  object_ref_risk: number;
  created_at: string;
  path_pattern?: string;
  http_method?: string;
  url?: string;
}

export class EndpointRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public upsertEndpoint(input: {
    programId: string;
    assetId?: string | null;
    url: string;
    httpMethod: string;
    pathPattern: string;
    queryParams?: string[];
    formFields?: string[];
    isAuthRoute?: boolean;
    sourceTool: string;
  }): { endpointId: string; created: boolean } {
    const existing = this.db
      .prepare(
        `SELECT id, query_params_json, form_fields_json, is_auth_route
         FROM endpoints
         WHERE program_id = ? AND http_method = ? AND url = ?
         LIMIT 1`,
      )
      .get(input.programId, input.httpMethod.toUpperCase(), input.url) as
      | { id: string; query_params_json: string; form_fields_json: string; is_auth_route: number }
      | undefined;

    if (existing) {
      const mergedQuery = Array.from(
        new Set([
          ...(JSON.parse(existing.query_params_json || '[]') as string[]),
          ...(input.queryParams ?? []),
        ]),
      );
      const mergedForms = Array.from(
        new Set([
          ...(JSON.parse(existing.form_fields_json || '[]') as string[]),
          ...(input.formFields ?? []),
        ]),
      );
      this.db
        .prepare(
          'UPDATE endpoints SET query_params_json = ?, form_fields_json = ?, is_auth_route = ? WHERE id = ?',
        )
        .run(
          JSON.stringify(mergedQuery),
          JSON.stringify(mergedForms),
          existing.is_auth_route === 1 || input.isAuthRoute ? 1 : 0,
          existing.id,
        );
      return { endpointId: existing.id, created: false };
    }

    const id = `ep_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO endpoints (
          id, program_id, asset_id, url, http_method, path_pattern,
          query_params_json, form_fields_json, is_auth_route, source_tool, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.assetId ?? null,
        input.url,
        input.httpMethod.toUpperCase(),
        input.pathPattern,
        JSON.stringify(Array.from(new Set(input.queryParams ?? []))),
        JSON.stringify(Array.from(new Set(input.formFields ?? []))),
        input.isAuthRoute ? 1 : 0,
        input.sourceTool,
        now,
      );
    return { endpointId: id, created: true };
  }

  public upsertApiEndpoint(input: {
    programId: string;
    endpointId: string;
    specVersion: string;
    operationId: string;
    requestSchema: Record<string, unknown>;
    responseSchema: Record<string, unknown>;
    sensitiveFields: string[];
    objectRefRisk: boolean;
  }): string {
    const existing = this.db
      .prepare('SELECT id FROM api_endpoints WHERE program_id = ? AND endpoint_id = ? LIMIT 1')
      .get(input.programId, input.endpointId) as { id: string } | undefined;

    if (existing) {
      this.db
        .prepare(
          `UPDATE api_endpoints
           SET spec_version = ?, operation_id = ?, request_schema_json = ?,
               response_schema_json = ?, sensitive_fields_json = ?, object_ref_risk = ?
           WHERE id = ?`,
        )
        .run(
          input.specVersion,
          input.operationId,
          JSON.stringify(input.requestSchema),
          JSON.stringify(input.responseSchema),
          JSON.stringify(input.sensitiveFields),
          input.objectRefRisk ? 1 : 0,
          existing.id,
        );
      return existing.id;
    }

    const id = `api_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO api_endpoints (
          id, program_id, endpoint_id, spec_version, operation_id,
          request_schema_json, response_schema_json, sensitive_fields_json, object_ref_risk, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.endpointId,
        input.specVersion,
        input.operationId,
        JSON.stringify(input.requestSchema),
        JSON.stringify(input.responseSchema),
        JSON.stringify(input.sensitiveFields),
        input.objectRefRisk ? 1 : 0,
        now,
      );
    return id;
  }

  public listEndpoints(programId?: string): EndpointRecord[] {
    const rows = programId
      ? (this.db
          .prepare('SELECT * FROM endpoints WHERE program_id = ? ORDER BY created_at DESC LIMIT 300')
          .all(programId) as unknown as EndpointRow[])
      : (this.db
          .prepare('SELECT * FROM endpoints ORDER BY created_at DESC LIMIT 300')
          .all() as unknown as EndpointRow[]);

    return rows.map((r) => ({
      id: r.id,
      programId: r.program_id,
      assetId: r.asset_id,
      url: r.url,
      httpMethod: r.http_method,
      pathPattern: r.path_pattern,
      queryParams: JSON.parse(r.query_params_json || '[]') as string[],
      formFields: JSON.parse(r.form_fields_json || '[]') as string[],
      isAuthRoute: r.is_auth_route === 1,
      sourceTool: r.source_tool,
      createdAt: r.created_at,
    }));
  }

  public listApiEndpoints(programId?: string): ApiEndpointRecord[] {
    const rows = programId
      ? (this.db
          .prepare(
            `SELECT a.*, e.path_pattern, e.http_method, e.url
             FROM api_endpoints a
             LEFT JOIN endpoints e ON e.id = a.endpoint_id
             WHERE a.program_id = ?
             ORDER BY a.object_ref_risk DESC, a.created_at DESC`,
          )
          .all(programId) as unknown as ApiEndpointRow[])
      : (this.db
          .prepare(
            `SELECT a.*, e.path_pattern, e.http_method, e.url
             FROM api_endpoints a
             LEFT JOIN endpoints e ON e.id = a.endpoint_id
             ORDER BY a.object_ref_risk DESC, a.created_at DESC
             LIMIT 200`,
          )
          .all() as unknown as ApiEndpointRow[]);

    return rows.map((r) => ({
      id: r.id,
      programId: r.program_id,
      endpointId: r.endpoint_id,
      specVersion: r.spec_version,
      operationId: r.operation_id,
      pathPattern: r.path_pattern,
      httpMethod: r.http_method,
      url: r.url,
      requestSchema: JSON.parse(r.request_schema_json || '{}') as Record<string, unknown>,
      responseSchema: JSON.parse(r.response_schema_json || '{}') as Record<string, unknown>,
      sensitiveFields: JSON.parse(r.sensitive_fields_json || '[]') as string[],
      objectRefRisk: r.object_ref_risk === 1,
      createdAt: r.created_at,
    }));
  }

  public countAll(): { endpoints: number; apiEndpoints: number } {
    const ep = this.db.prepare('SELECT COUNT(*) AS count FROM endpoints').get() as { count: number };
    const api = this.db.prepare('SELECT COUNT(*) AS count FROM api_endpoints').get() as { count: number };
    return { endpoints: ep.count ?? 0, apiEndpoints: api.count ?? 0 };
  }
}
