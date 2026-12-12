import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AuditLogEntry } from '../../../shared/types.ts';
import { redactSensitiveObject } from '../../security/redaction.ts';

export interface CreateAuditInput {
  programId?: string | null;
  actorId?: string;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: AuditLogEntry['outcome'];
  details?: Record<string, unknown>;
}

interface AuditRow {
  id: string;
  program_id: string | null;
  program_name?: string | null;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: AuditLogEntry['outcome'];
  details_json: string;
  created_at: string;
}

export class AuditRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public log(input: CreateAuditInput): AuditLogEntry {
    const id = `aud_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    const safeDetails = redactSensitiveObject(input.details ?? {});

    this.db
      .prepare(
        `INSERT INTO audit_logs (
          id, program_id, actor_id, action, resource_type, resource_id, outcome, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId ?? null,
        input.actorId ?? 'usr_lead_01',
        input.action,
        input.resourceType,
        input.resourceId ?? null,
        input.outcome,
        JSON.stringify(safeDetails),
        createdAt,
      );

    return {
      id,
      programId: input.programId ?? null,
      actorId: input.actorId ?? 'usr_lead_01',
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId ?? null,
      outcome: input.outcome,
      details: safeDetails,
      createdAt,
    };
  }

  public list(options?: {
    programId?: string;
    action?: string;
    outcome?: string;
    limit?: number;
  }): AuditLogEntry[] {
    const conditions: string[] = [];
    const params: Array<string | number> = [];

    if (options?.programId) {
      conditions.push('a.program_id = ?');
      params.push(options.programId);
    }
    if (options?.action) {
      conditions.push('a.action = ?');
      params.push(options.action);
    }
    if (options?.outcome) {
      conditions.push('a.outcome = ?');
      params.push(options.outcome);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const limit = Math.min(Math.max(options?.limit ?? 100, 1), 500);
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT a.*, p.name AS program_name
         FROM audit_logs a
         LEFT JOIN programs p ON p.id = a.program_id
         ${where}
         ORDER BY a.created_at DESC
         LIMIT ?`,
      )
      .all(...params) as unknown as AuditRow[];

    return rows.map((row) => ({
      id: row.id,
      programId: row.program_id,
      programName: row.program_name ?? null,
      actorId: row.actor_id,
      action: row.action,
      resourceType: row.resource_type,
      resourceId: row.resource_id,
      outcome: row.outcome,
      details: JSON.parse(row.details_json || '{}') as Record<string, unknown>,
      createdAt: row.created_at,
    }));
  }

  public getAuthCheckStats(): {
    total: number;
    allowed: number;
    denied: number;
    byDay: Array<{ day: string; allowed: number; denied: number; approvalRequired: number }>;
  } {
    const totals = this.db
      .prepare(
        `SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN outcome = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed,
          SUM(CASE WHEN outcome = 'DENIED' THEN 1 ELSE 0 END) AS denied
         FROM audit_logs
         WHERE action = 'AUTH_CHECK'`,
      )
      .get() as { total: number; allowed: number | null; denied: number | null };

    const dayRows = this.db
      .prepare(
        `SELECT
          substr(created_at, 1, 10) AS day,
          SUM(CASE WHEN outcome = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed,
          SUM(CASE WHEN outcome = 'DENIED' THEN 1 ELSE 0 END) AS denied,
          SUM(CASE WHEN outcome = 'REQUIRES_HUMAN_APPROVAL' THEN 1 ELSE 0 END) AS approval_required
         FROM audit_logs
         WHERE action = 'AUTH_CHECK'
         GROUP BY substr(created_at, 1, 10)
         ORDER BY day ASC
         LIMIT 14`,
      )
      .all() as Array<{
      day: string;
      allowed: number;
      denied: number;
      approval_required: number;
    }>;

    return {
      total: totals.total ?? 0,
      allowed: totals.allowed ?? 0,
      denied: totals.denied ?? 0,
      byDay: dayRows.map((r) => ({
        day: r.day,
        allowed: r.allowed ?? 0,
        denied: r.denied ?? 0,
        approvalRequired: r.approval_required ?? 0,
      })),
    };
  }
}
