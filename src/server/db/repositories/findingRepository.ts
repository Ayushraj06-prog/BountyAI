import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  EpistemicStatus,
  FindingRecord,
  FindingSeverity,
  ValidationStatus,
} from '../../../shared/types.ts';
import { classifyVulnerabilityCategory } from '../../security/cvss.ts';

interface FindingRow {
  id: string;
  program_id: string;
  program_name?: string;
  endpoint_id: string | null;
  title: string;
  affected_endpoint: string;
  vulnerability_category: string;
  severity: FindingSeverity;
  confidence_score: number;
  epistemic_status: EpistemicStatus;
  validation_status: ValidationStatus;
  duplicate_fingerprint: string;
  cwe_id: string;
  cvss_vector: string;
  technical_explanation: string;
  remediation: string;
  evidence_refs_json: string;
  discovered_at: string;
  updated_at: string;
}

function mapFinding(row: FindingRow): FindingRecord {
  const catalog = classifyVulnerabilityCategory(`${row.vulnerability_category} ${row.title}`);
  const evidenceRefs = JSON.parse(row.evidence_refs_json || '[]') as string[];

  const missingEvidence: string[] = [];
  if (evidenceRefs.length === 0) {
    missingEvidence.push('No linked redacted HTTP request/response evidence recorded yet.');
  }
  if (!row.cvss_vector) {
    missingEvidence.push('CVSS v3.1 vector not yet calculated.');
  }
  if (row.validation_status === 'UNVERIFIED') {
    missingEvidence.push('Requires manual researcher verification before status can become CONFIRMED.');
  }

  return {
    id: row.id,
    programId: row.program_id,
    programName: row.program_name,
    endpointId: row.endpoint_id,
    title: row.title,
    affectedEndpoint: row.affected_endpoint,
    vulnerabilityCategory: row.vulnerability_category,
    severity: row.severity,
    confidenceScore: row.confidence_score,
    epistemicStatus: row.epistemic_status,
    validationStatus: row.validation_status,
    duplicateFingerprint: row.duplicate_fingerprint,
    cweId: row.cwe_id || catalog.cweId,
    cvssVector: row.cvss_vector,
    technicalExplanation: row.technical_explanation,
    remediation: row.remediation || catalog.remediationSummary,
    evidenceRefs,
    falsePositiveIndicators: catalog.falsePositiveChecks,
    missingEvidence,
    safeVerificationSteps: catalog.safeVerificationChecklist,
    discoveredAt: row.discovered_at,
    updatedAt: row.updated_at,
  };
}

export function computeDuplicateFingerprint(
  programId: string,
  category: string,
  affectedEndpoint: string,
  title: string,
): string {
  const normalizedEndpoint = affectedEndpoint.trim().toLowerCase().split('?')[0];
  const raw = `${programId}|${category.trim().toLowerCase()}|${normalizedEndpoint}|${title.trim().toLowerCase()}`;
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 24);
}

export class FindingRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public findByFingerprint(programId: string, fingerprint: string): FindingRecord | null {
    const row = this.db
      .prepare(
        `SELECT f.*, p.name AS program_name
         FROM findings f
         JOIN programs p ON p.id = f.program_id
         WHERE f.program_id = ? AND f.duplicate_fingerprint = ?
         LIMIT 1`,
      )
      .get(programId, fingerprint) as unknown as FindingRow | undefined;
    return row ? mapFinding(row) : null;
  }

  public create(input: {
    programId: string;
    endpointId?: string | null;
    title: string;
    affectedEndpoint: string;
    vulnerabilityCategory: string;
    severity: FindingSeverity;
    confidenceScore: number;
    epistemicStatus?: EpistemicStatus;
    validationStatus?: ValidationStatus;
    cweId?: string;
    cvssVector?: string;
    technicalExplanation?: string;
    remediation?: string;
    evidenceRefs?: string[];
  }): { finding: FindingRecord; isDuplicate: boolean } {
    const fingerprint = computeDuplicateFingerprint(
      input.programId,
      input.vulnerabilityCategory,
      input.affectedEndpoint,
      input.title,
    );

    const existing = this.findByFingerprint(input.programId, fingerprint);
    if (existing) {
      return { finding: existing, isDuplicate: true };
    }

    const id = `fnd_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const catalog = classifyVulnerabilityCategory(`${input.vulnerabilityCategory} ${input.title}`);

    // Safety invariant: newly imported/created findings default to UNVERIFIED unless explicitly human-validated
    const validationStatus = input.validationStatus ?? 'UNVERIFIED';
    const epistemicStatus =
      validationStatus === 'CONFIRMED'
        ? 'HUMAN_VALIDATED_FINDING'
        : (input.epistemicStatus ?? 'UNVERIFIED_FINDING');

    this.db
      .prepare(
        `INSERT INTO findings (
          id, program_id, endpoint_id, title, affected_endpoint, vulnerability_category,
          severity, confidence_score, epistemic_status, validation_status,
          duplicate_fingerprint, cwe_id, cvss_vector, technical_explanation,
          remediation, evidence_refs_json, discovered_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.endpointId ?? null,
        input.title.trim(),
        input.affectedEndpoint.trim(),
        input.vulnerabilityCategory.trim(),
        input.severity,
        Math.min(1, Math.max(0, input.confidenceScore)),
        epistemicStatus,
        validationStatus,
        fingerprint,
        input.cweId?.trim() || catalog.cweId,
        input.cvssVector?.trim() || '',
        (input.technicalExplanation ?? '').trim(),
        input.remediation?.trim() || catalog.remediationSummary,
        JSON.stringify(input.evidenceRefs ?? []),
        now,
        now,
      );

    return { finding: this.getById(id)!, isDuplicate: false };
  }

  public getById(id: string): FindingRecord | null {
    const row = this.db
      .prepare(
        `SELECT f.*, p.name AS program_name
         FROM findings f
         JOIN programs p ON p.id = f.program_id
         WHERE f.id = ?`,
      )
      .get(id) as unknown as FindingRow | undefined;
    return row ? mapFinding(row) : null;
  }

  public listFindings(filters?: {
    programId?: string;
    severity?: FindingSeverity;
    validationStatus?: ValidationStatus;
  }): FindingRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];

    if (filters?.programId) {
      clauses.push('f.program_id = ?');
      params.push(filters.programId);
    }
    if (filters?.severity) {
      clauses.push('f.severity = ?');
      params.push(filters.severity);
    }
    if (filters?.validationStatus) {
      clauses.push('f.validation_status = ?');
      params.push(filters.validationStatus);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT f.*, p.name AS program_name
         FROM findings f
         JOIN programs p ON p.id = f.program_id
         ${where}
         ORDER BY
           CASE f.severity
             WHEN 'CRITICAL' THEN 0
             WHEN 'HIGH' THEN 1
             WHEN 'MEDIUM' THEN 2
             WHEN 'LOW' THEN 3
             ELSE 4
           END,
           f.discovered_at DESC`,
      )
      .all(...params) as unknown as FindingRow[];

    return rows.map(mapFinding);
  }

  public update(
    id: string,
    patch: Partial<{
      severity: FindingSeverity;
      validationStatus: ValidationStatus;
      epistemicStatus: EpistemicStatus;
      cweId: string;
      cvssVector: string;
      technicalExplanation: string;
      remediation: string;
      evidenceRefs: string[];
    }>,
  ): FindingRecord | null {
    const existing = this.getById(id);
    if (!existing) return null;

    const nextValidation = patch.validationStatus ?? existing.validationStatus;
    const nextEpistemic =
      patch.epistemicStatus ??
      (nextValidation === 'CONFIRMED' ? 'HUMAN_VALIDATED_FINDING' : existing.epistemicStatus);

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE findings SET
          severity = ?,
          validation_status = ?,
          epistemic_status = ?,
          cwe_id = ?,
          cvss_vector = ?,
          technical_explanation = ?,
          remediation = ?,
          evidence_refs_json = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .run(
        patch.severity ?? existing.severity,
        nextValidation,
        nextEpistemic,
        patch.cweId ?? existing.cweId,
        patch.cvssVector ?? existing.cvssVector,
        patch.technicalExplanation ?? existing.technicalExplanation,
        patch.remediation ?? existing.remediation,
        JSON.stringify(patch.evidenceRefs ?? existing.evidenceRefs),
        now,
        id,
      );

    return this.getById(id);
  }

  public attachEvidenceRef(findingId: string, evidenceId: string): void {
    const existing = this.getById(findingId);
    if (!existing) return;
    if (existing.evidenceRefs.includes(evidenceId)) return;
    this.update(findingId, { evidenceRefs: [...existing.evidenceRefs, evidenceId] });
  }

  public getCounts(): {
    potential: number;
    validated: number;
    bySeverity: Array<{ severity: FindingSeverity; count: number }>;
  } {
    const totals = this.db
      .prepare(
        `SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN validation_status = 'CONFIRMED' THEN 1 ELSE 0 END) AS validated
         FROM findings
         WHERE validation_status != 'FALSE_POSITIVE' AND validation_status != 'DUPLICATE'`,
      )
      .get() as { total: number; validated: number | null };

    const sevRows = this.db
      .prepare('SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity')
      .all() as Array<{ severity: FindingSeverity; count: number }>;

    const map = new Map<FindingSeverity, number>(sevRows.map((r) => [r.severity, r.count]));
    const severities: FindingSeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

    return {
      potential: totals.total ?? 0,
      validated: totals.validated ?? 0,
      bySeverity: severities.map((severity) => ({ severity, count: map.get(severity) ?? 0 })),
    };
  }
}
