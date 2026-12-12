import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { ApprovalRequest, ApprovalStatus } from '../../../shared/types.ts';

interface ApprovalRow {
  id: string;
  program_id: string;
  program_name?: string;
  request_type: ApprovalRequest['requestType'];
  title: string;
  details: string;
  target_ref: string;
  status: ApprovalStatus;
  requested_by: string;
  decided_by: string | null;
  decision_notes: string | null;
  created_at: string;
  decided_at: string | null;
}

function mapApproval(row: ApprovalRow): ApprovalRequest {
  return {
    id: row.id,
    programId: row.program_id,
    programName: row.program_name,
    requestType: row.request_type,
    title: row.title,
    details: row.details,
    targetRef: row.target_ref,
    status: row.status,
    requestedBy: row.requested_by,
    decidedBy: row.decided_by,
    decisionNotes: row.decision_notes,
    createdAt: row.created_at,
    decidedAt: row.decided_at,
  };
}

export class ApprovalRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public list(status?: ApprovalStatus): ApprovalRequest[] {
    const rows = status
      ? (this.db
          .prepare(
            `SELECT r.*, p.name AS program_name
             FROM approval_requests r
             JOIN programs p ON p.id = r.program_id
             WHERE r.status = ?
             ORDER BY r.created_at DESC`,
          )
          .all(status) as unknown as ApprovalRow[])
      : (this.db
          .prepare(
            `SELECT r.*, p.name AS program_name
             FROM approval_requests r
             JOIN programs p ON p.id = r.program_id
             ORDER BY CASE WHEN r.status = 'PENDING' THEN 0 ELSE 1 END, r.created_at DESC`,
          )
          .all() as unknown as ApprovalRow[]);

    return rows.map(mapApproval);
  }

  public hasPendingApprovalForTarget(programId: string, refs: string[]): ApprovalRequest | null {
    const cleanedRefs = refs.filter(Boolean);
    if (cleanedRefs.length === 0) return null;

    const placeholders = cleanedRefs.map(() => '?').join(', ');
    const row = this.db
      .prepare(
        `SELECT r.*, p.name AS program_name
         FROM approval_requests r
         JOIN programs p ON p.id = r.program_id
         WHERE r.program_id = ? AND r.status = 'PENDING' AND r.target_ref IN (${placeholders})
         LIMIT 1`,
      )
      .get(programId, ...cleanedRefs) as unknown as ApprovalRow | undefined;

    return row ? mapApproval(row) : null;
  }

  public create(input: {
    programId: string;
    requestType: ApprovalRequest['requestType'];
    title: string;
    details: string;
    targetRef?: string;
    requestedBy?: string;
  }): ApprovalRequest {
    const id = `apr_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO approval_requests (
          id, program_id, request_type, title, details, target_ref, status, requested_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.requestType,
        input.title.trim(),
        input.details.trim(),
        (input.targetRef ?? '').trim(),
        input.requestedBy ?? 'usr_lead_01',
        now,
      );

    const row = this.db
      .prepare(
        `SELECT r.*, p.name AS program_name
         FROM approval_requests r
         JOIN programs p ON p.id = r.program_id
         WHERE r.id = ?`,
      )
      .get(id) as unknown as ApprovalRow;
    return mapApproval(row);
  }

  public decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string,
    decisionNotes?: string,
  ): ApprovalRequest | null {
    const existing = this.db
      .prepare('SELECT id, status FROM approval_requests WHERE id = ?')
      .get(id) as { id: string; status: ApprovalStatus } | undefined;
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE approval_requests
         SET status = ?, decided_by = ?, decision_notes = ?, decided_at = ?
         WHERE id = ?`,
      )
      .run(decision, decidedBy, (decisionNotes ?? '').trim(), now, id);

    const row = this.db
      .prepare(
        `SELECT r.*, p.name AS program_name
         FROM approval_requests r
         JOIN programs p ON p.id = r.program_id
         WHERE r.id = ?`,
      )
      .get(id) as unknown as ApprovalRow;
    return mapApproval(row);
  }
}
