import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  EvidenceRecord,
  EvidenceType,
  ReportExportFormat,
  ReportRecord,
  ResearchNoteRecord,
} from '../../../shared/types.ts';
import { redactSensitiveText } from '../../security/redaction.ts';

interface EvidenceRow {
  id: string;
  program_id: string;
  program_name?: string;
  finding_id: string | null;
  evidence_type: EvidenceType;
  title: string;
  redacted_request: string;
  redacted_response: string;
  artifact_path: string;
  sha256_hash: string;
  redaction_applied: number;
  captured_at: string;
}

interface ReportRow {
  id: string;
  program_id: string;
  program_name?: string;
  finding_id: string | null;
  title: string;
  export_format: ReportExportFormat;
  content: string;
  validation_status: string;
  created_at: string;
}

interface NoteRow {
  id: string;
  program_id: string;
  finding_id: string | null;
  author_id: string;
  title: string;
  body: string;
  tags_json: string;
  created_at: string;
  updated_at: string;
}

export class EvidenceReportRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public createEvidence(input: {
    programId: string;
    findingId?: string | null;
    evidenceType: EvidenceType;
    title: string;
    requestRaw?: string;
    responseRaw?: string;
    artifactPath?: string;
  }): { evidence: EvidenceRecord; isDuplicate: boolean } {
    const redactedRequest = redactSensitiveText(input.requestRaw ?? '');
    const redactedResponse = redactSensitiveText(input.responseRaw ?? '');
    const hashPayload = `${input.programId}|${input.evidenceType}|${redactedRequest}|${redactedResponse}|${input.artifactPath ?? ''}`;
    const sha256Hash = crypto.createHash('sha256').update(hashPayload).digest('hex');

    const existing = this.db
      .prepare(
        `SELECT e.*, p.name AS program_name
         FROM evidence e
         JOIN programs p ON p.id = e.program_id
         WHERE e.program_id = ? AND e.sha256_hash = ?
         LIMIT 1`,
      )
      .get(input.programId, sha256Hash) as unknown as EvidenceRow | undefined;

    if (existing) {
      return { evidence: this.mapEvidence(existing), isDuplicate: true };
    }

    const id = `evd_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO evidence (
          id, program_id, finding_id, evidence_type, title,
          redacted_request, redacted_response, artifact_path,
          sha256_hash, redaction_applied, captured_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      )
      .run(
        id,
        input.programId,
        input.findingId ?? null,
        input.evidenceType,
        input.title.trim(),
        redactedRequest,
        redactedResponse,
        (input.artifactPath ?? '').trim(),
        sha256Hash,
        now,
      );

    const created = this.db
      .prepare(
        `SELECT e.*, p.name AS program_name
         FROM evidence e
         JOIN programs p ON p.id = e.program_id
         WHERE e.id = ?`,
      )
      .get(id) as unknown as EvidenceRow;

    return { evidence: this.mapEvidence(created), isDuplicate: false };
  }

  public listEvidence(filters?: { programId?: string; findingId?: string }): EvidenceRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (filters?.programId) {
      clauses.push('e.program_id = ?');
      params.push(filters.programId);
    }
    if (filters?.findingId) {
      clauses.push('e.finding_id = ?');
      params.push(filters.findingId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT e.*, p.name AS program_name
         FROM evidence e
         JOIN programs p ON p.id = e.program_id
         ${where}
         ORDER BY e.captured_at DESC LIMIT 200`,
      )
      .all(...params) as unknown as EvidenceRow[];
    return rows.map((r) => this.mapEvidence(r));
  }

  public saveReport(input: {
    programId: string;
    findingId?: string | null;
    title: string;
    exportFormat: ReportExportFormat;
    content: string;
    validationStatus: string;
  }): ReportRecord {
    const id = `rpt_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO reports (id, program_id, finding_id, title, export_format, content, validation_status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.findingId ?? null,
        input.title.trim(),
        input.exportFormat,
        input.content,
        input.validationStatus,
        now,
      );

    const row = this.db
      .prepare(
        `SELECT r.*, p.name AS program_name
         FROM reports r
         JOIN programs p ON p.id = r.program_id
         WHERE r.id = ?`,
      )
      .get(id) as unknown as ReportRow;
    return this.mapReport(row);
  }

  public listReports(programId?: string): ReportRecord[] {
    const rows = programId
      ? (this.db
          .prepare(
            `SELECT r.*, p.name AS program_name
             FROM reports r
             JOIN programs p ON p.id = r.program_id
             WHERE r.program_id = ?
             ORDER BY r.created_at DESC`,
          )
          .all(programId) as unknown as ReportRow[])
      : (this.db
          .prepare(
            `SELECT r.*, p.name AS program_name
             FROM reports r
             JOIN programs p ON p.id = r.program_id
             ORDER BY r.created_at DESC LIMIT 100`,
          )
          .all() as unknown as ReportRow[]);
    return rows.map((r) => this.mapReport(r));
  }

  public createNote(input: {
    programId: string;
    findingId?: string | null;
    authorId?: string;
    title: string;
    body: string;
    tags?: string[];
  }): ResearchNoteRecord {
    const id = `nte_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const safeBody = redactSensitiveText(input.body);

    this.db
      .prepare(
        `INSERT INTO research_notes (id, program_id, finding_id, author_id, title, body, tags_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.findingId ?? null,
        input.authorId ?? 'usr_lead_01',
        input.title.trim(),
        safeBody,
        JSON.stringify(input.tags ?? []),
        now,
        now,
      );

    const row = this.db.prepare('SELECT * FROM research_notes WHERE id = ?').get(id) as unknown as NoteRow;
    return this.mapNote(row);
  }

  public listNotes(programId?: string): ResearchNoteRecord[] {
    const rows = programId
      ? (this.db
          .prepare('SELECT * FROM research_notes WHERE program_id = ? ORDER BY updated_at DESC')
          .all(programId) as unknown as NoteRow[])
      : (this.db
          .prepare('SELECT * FROM research_notes ORDER BY updated_at DESC LIMIT 100')
          .all() as unknown as NoteRow[]);
    return rows.map((r) => this.mapNote(r));
  }

  public getCounts(): { evidence: number; reports: number } {
    const ev = this.db.prepare('SELECT COUNT(*) AS count FROM evidence').get() as { count: number };
    const rp = this.db.prepare('SELECT COUNT(*) AS count FROM reports').get() as { count: number };
    return { evidence: ev.count ?? 0, reports: rp.count ?? 0 };
  }

  private mapEvidence(row: EvidenceRow): EvidenceRecord {
    return {
      id: row.id,
      programId: row.program_id,
      programName: row.program_name,
      findingId: row.finding_id,
      evidenceType: row.evidence_type,
      title: row.title,
      redactedRequest: row.redacted_request,
      redactedResponse: row.redacted_response,
      artifactPath: row.artifact_path,
      sha256Hash: row.sha256_hash,
      redactionApplied: row.redaction_applied === 1,
      capturedAt: row.captured_at,
    };
  }

  private mapReport(row: ReportRow): ReportRecord {
    return {
      id: row.id,
      programId: row.program_id,
      programName: row.program_name,
      findingId: row.finding_id,
      title: row.title,
      exportFormat: row.export_format,
      content: row.content,
      validationStatus: row.validation_status,
      createdAt: row.created_at,
    };
  }

  private mapNote(row: NoteRow): ResearchNoteRecord {
    return {
      id: row.id,
      programId: row.program_id,
      findingId: row.finding_id,
      authorId: row.author_id,
      title: row.title,
      body: row.body,
      tags: JSON.parse(row.tags_json || '[]') as string[],
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }
}
