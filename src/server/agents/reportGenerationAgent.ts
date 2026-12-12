import type {
  EvidenceRecord,
  FindingRecord,
  ReportExportFormat,
  ReportRecord,
  ReportTemplateType,
} from '../../shared/types.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EvidenceReportRepository } from '../db/repositories/evidenceReportRepository.ts';
import type { FindingRepository } from '../db/repositories/findingRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';

export interface GenerateReportOptions {
  findingId: string;
  exportFormat: ReportExportFormat;
  template?: ReportTemplateType;
  preconditions?: string;
  reproductionSteps?: string[];
  securityImpact?: string;
  actorId?: string;
}

export function mapToBugcrowdVrt(category: string, cweId: string): string {
  const text = `${category} ${cweId}`.toLowerCase();
  if (text.includes('idor') || text.includes('bola') || text.includes('cwe-639')) {
    return 'Broken Access Control > Insecure Direct Object References (IDOR)';
  }
  if (text.includes('bfla') || text.includes('privilege') || text.includes('cwe-285')) {
    return 'Broken Access Control > Privilege Escalation';
  }
  if (text.includes('xss') || text.includes('cwe-79')) {
    return 'Cross-Site Scripting (XSS) > Stored / Reflected / DOM';
  }
  if (text.includes('sql') || text.includes('cwe-89')) {
    return 'Server-Side Injection > SQL Injection';
  }
  if (text.includes('ssrf') || text.includes('cwe-918')) {
    return 'Server-Side Injection > Server-Side Request Forgery (SSRF)';
  }
  if (text.includes('cors') || text.includes('cwe-942')) {
    return 'Server Security Misconfiguration > Misconfigured CORS';
  }
  if (text.includes('jwt') || text.includes('auth') || text.includes('session')) {
    return 'Broken Authentication and Session Management';
  }
  if (text.includes('redirect') || text.includes('cwe-601')) {
    return 'Unvalidated Redirects and Forwards > Open Redirect';
  }
  if (text.includes('header') || text.includes('csp') || text.includes('cookie')) {
    return 'Server Security Misconfiguration > Missing Security Headers / Cookie Flags';
  }
  return 'Sensitive Data Exposure / Application Logic Weakness';
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractAssetHost(endpoint: string): string {
  try {
    return new URL(endpoint).hostname;
  } catch {
    return endpoint;
  }
}

function buildReportData(
  finding: FindingRecord,
  programName: string,
  evidence: EvidenceRecord[],
  options: GenerateReportOptions,
) {
  const affectedAsset = extractAssetHost(finding.affectedEndpoint);
  const preconditions =
    options.preconditions?.trim() ||
    'Authorized security research account under program safe harbor; non-destructive verification against researcher-owned test data.';
  const reproductionSteps =
    options.reproductionSteps && options.reproductionSteps.length > 0
      ? options.reproductionSteps
      : finding.safeVerificationSteps && finding.safeVerificationSteps.length > 0
        ? finding.safeVerificationSteps
        : [
            `Navigate to authorized endpoint: ${finding.affectedEndpoint}`,
            'Inspect server response headers and body using a researcher-owned test session.',
            'Document the observed security behavior and capture redacted HTTP evidence.',
          ];
  const securityImpact =
    options.securityImpact?.trim() ||
    `If confirmed in production, this ${finding.vulnerabilityCategory} condition (${finding.cweId}) could impact confidentiality, integrity, or access boundaries on ${affectedAsset}.`;

  return {
    title: finding.title,
    programName,
    vulnerabilityCategory: finding.vulnerabilityCategory,
    affectedAsset,
    affectedEndpoint: finding.affectedEndpoint,
    description: `Potential ${finding.vulnerabilityCategory} observation identified on ${affectedAsset}.`,
    technicalExplanation: finding.technicalExplanation,
    preconditions,
    reproductionSteps,
    evidence: evidence.map((e) => ({
      id: e.id,
      title: e.title,
      type: e.evidenceType,
      capturedAt: e.capturedAt,
      sha256Hash: e.sha256Hash,
      redactedRequest: e.redactedRequest,
      redactedResponse: e.redactedResponse,
    })),
    securityImpact,
    severityAssessment: {
      severity: finding.severity,
      cvssVector: finding.cvssVector || 'Not yet scored',
      confidenceScore: finding.confidenceScore,
    },
    cweClassification: finding.cweId,
    suggestedRemediation: finding.remediation,
    validationStatus: finding.validationStatus,
    epistemicStatus: finding.epistemicStatus,
    generatedAt: new Date().toISOString(),
  };
}

function renderMarkdown(
  data: ReturnType<typeof buildReportData>,
  template: ReportTemplateType = 'STANDARD',
): string {
  const stepsMd = data.reproductionSteps.map((s, idx) => `${idx + 1}. ${s}`).join('\n');
  const evidenceMd =
    data.evidence.length > 0
      ? data.evidence
          .map(
            (ev) =>
              `### ${ev.title} (${ev.type})\n- Captured: ${ev.capturedAt}\n- SHA-256: \`${ev.sha256Hash}\`\n\n\`\`\`http\n${ev.redactedRequest || '(No request captured)'}\n\n${ev.redactedResponse || '(No response captured)'}\n\`\`\``,
          )
          .join('\n\n')
      : '_No redacted evidence artifacts attached yet._';

  if (template === 'HACKERONE') {
    return `# ${data.title}

## Summary
${data.description}

| HackerOne Field | Value |
| --- | --- |
| **Program** | ${data.programName} |
| **Asset** | \`${data.affectedAsset}\` |
| **Weakness (CWE)** | \`${data.cweClassification}\` (${data.vulnerabilityCategory}) |
| **Severity / CVSS v3.1** | ${data.severityAssessment.severity} · \`${data.severityAssessment.cvssVector}\` |
| **Validation Status** | ${data.validationStatus} (${data.epistemicStatus}) |

## Technical Details
${data.technicalExplanation || 'Pending technical elaboration.'}

## Steps To Reproduce
**Preconditions:** ${data.preconditions}

${stepsMd}

## Supporting Material / References (Redacted)
${evidenceMd}

## Impact
${data.securityImpact}

## Recommended Fix
${data.suggestedRemediation}

---
_Prepared in HackerOne Submission Format by BountyAI (${data.generatedAt})._
`;
  }

  if (template === 'BUGCROWD') {
    const vrt = mapToBugcrowdVrt(data.vulnerabilityCategory, data.cweClassification);
    return `# ${data.title}

## Bugcrowd Submission Metadata
- **Target / Program:** ${data.programName}
- **VRT Category:** ${vrt}
- **Target URL / Asset:** \`${data.affectedEndpoint}\`
- **CWE:** \`${data.cweClassification}\`
- **Suggested Priority / Severity:** ${data.severityAssessment.severity} (\`${data.severityAssessment.cvssVector}\`)
- **Validation Status:** ${data.validationStatus}

## Description
${data.description}

${data.technicalExplanation || ''}

## Preconditions
${data.preconditions}

## Proof of Concept / Reproduction Steps
${stepsMd}

## Redacted HTTP Evidence
${evidenceMd}

## Business & Security Impact
${data.securityImpact}

## Remediation Guidance
${data.suggestedRemediation}

---
_Prepared in Bugcrowd Submission Format (VRT Mapped) by BountyAI (${data.generatedAt})._
`;
  }

  return `# ${data.title}

- **Program:** ${data.programName}
- **Vulnerability Category:** ${data.vulnerabilityCategory}
- **CWE Classification:** ${data.cweClassification}
- **Severity Assessment:** ${data.severityAssessment.severity} (${data.severityAssessment.cvssVector})
- **Validation Status:** ${data.validationStatus} (${data.epistemicStatus})
- **Affected Asset:** \`${data.affectedAsset}\`
- **Affected Endpoint:** \`${data.affectedEndpoint}\`

## Description
${data.description}

## Technical Explanation
${data.technicalExplanation || 'Pending technical elaboration.'}

## Preconditions
${data.preconditions}

## Reproduction & Safe Verification Steps
${stepsMd}

## Evidence (Redacted)
${evidenceMd}

## Security Impact
${data.securityImpact}

## Suggested Remediation
${data.suggestedRemediation}

---
_Generated by BountyAI at ${data.generatedAt}. Validation status: ${data.validationStatus}._
`;
}

function renderHtml(data: ReturnType<typeof buildReportData>): string {
  const stepsHtml = data.reproductionSteps
    .map((s) => `<li>${escapeHtml(s)}</li>`)
    .join('\n        ');

  const evidenceHtml =
    data.evidence.length > 0
      ? data.evidence
          .map(
            (ev) => `<div class="evidence-block">
          <h3>${escapeHtml(ev.title)} (${escapeHtml(ev.type)})</h3>
          <p class="meta">Captured: ${escapeHtml(ev.capturedAt)} | SHA-256: <code>${escapeHtml(ev.sha256Hash)}</code></p>
          <pre>${escapeHtml(ev.redactedRequest || '(No request captured)')}\n\n${escapeHtml(ev.redactedResponse || '(No response captured)')}</pre>
        </div>`,
          )
          .join('\n')
      : '<p><em>No redacted evidence artifacts attached yet.</em></p>';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(data.title)} — Security Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; max-width: 860px; margin: 40px auto; padding: 0 24px; line-height: 1.6; }
    h1 { font-size: 24px; border-bottom: 1px solid #e2e8f0; padding-bottom: 12px; }
    h2 { font-size: 16px; margin-top: 28px; color: #1e293b; }
    table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13px; }
    th, td { text-align: left; padding: 8px 12px; border: 1px solid #e2e8f0; }
    th { background: #f8fafc; width: 210px; }
    pre { background: #0f172a; color: #f8fafc; padding: 14px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .meta { font-size: 12px; color: #64748b; }
  </style>
</head>
<body>
  <h1>${escapeHtml(data.title)}</h1>
  <table>
    <tr><th>Program</th><td>${escapeHtml(data.programName)}</td></tr>
    <tr><th>Vulnerability Category</th><td>${escapeHtml(data.vulnerabilityCategory)}</td></tr>
    <tr><th>CWE Classification</th><td><code>${escapeHtml(data.cweClassification)}</code></td></tr>
    <tr><th>Severity Assessment</th><td>${escapeHtml(data.severityAssessment.severity)} (<code>${escapeHtml(data.severityAssessment.cvssVector)}</code>)</td></tr>
    <tr><th>Validation Status</th><td>${escapeHtml(data.validationStatus)} / ${escapeHtml(data.epistemicStatus)}</td></tr>
    <tr><th>Affected Asset</th><td><code>${escapeHtml(data.affectedAsset)}</code></td></tr>
    <tr><th>Affected Endpoint</th><td><code>${escapeHtml(data.affectedEndpoint)}</code></td></tr>
  </table>

  <h2>Description</h2>
  <p>${escapeHtml(data.description)}</p>

  <h2>Technical Explanation</h2>
  <p>${escapeHtml(data.technicalExplanation || 'Pending technical elaboration.')}</p>

  <h2>Preconditions</h2>
  <p>${escapeHtml(data.preconditions)}</p>

  <h2>Reproduction &amp; Safe Verification Steps</h2>
  <ol>
    ${stepsHtml}
  </ol>

  <h2>Evidence (Redacted)</h2>
  ${evidenceHtml}

  <h2>Security Impact</h2>
  <p>${escapeHtml(data.securityImpact)}</p>

  <h2>Suggested Remediation</h2>
  <p>${escapeHtml(data.suggestedRemediation)}</p>
</body>
</html>`;
}

export class ReportGenerationAgent {
  private readonly programRepo: ProgramRepository;
  private readonly findingRepo: FindingRepository;
  private readonly evidenceRepo: EvidenceReportRepository;
  private readonly auditRepo: AuditRepository;

  constructor(deps: {
    programRepo: ProgramRepository;
    findingRepo: FindingRepository;
    evidenceRepo: EvidenceReportRepository;
    auditRepo: AuditRepository;
  }) {
    this.programRepo = deps.programRepo;
    this.findingRepo = deps.findingRepo;
    this.evidenceRepo = deps.evidenceRepo;
    this.auditRepo = deps.auditRepo;
  }

  public generateReport(options: GenerateReportOptions): ReportRecord {
    const finding = this.findingRepo.getById(options.findingId);
    if (!finding) {
      throw new Error(`Finding "${options.findingId}" not found.`);
    }
    const program = this.programRepo.getById(finding.programId);
    const programName = program?.name ?? finding.programName ?? 'Authorized Program';
    const linkedEvidence = this.evidenceRepo.listEvidence({
      programId: finding.programId,
      findingId: finding.id,
    });

    const template: ReportTemplateType = options.template ?? 'STANDARD';
    const structured = {
      ...buildReportData(finding, programName, linkedEvidence, options),
      submissionTemplate: template,
      bugcrowdVrt: mapToBugcrowdVrt(finding.vulnerabilityCategory, finding.cweId),
    };

    let content: string;
    if (options.exportFormat === 'JSON') {
      content = JSON.stringify(structured, null, 2);
    } else if (options.exportFormat === 'HTML') {
      content = renderHtml(structured);
    } else {
      content = renderMarkdown(structured, template);
    }

    const templateSuffix = template !== 'STANDARD' ? ` · ${template}` : '';
    const saved = this.evidenceRepo.saveReport({
      programId: finding.programId,
      findingId: finding.id,
      title: `${finding.title} (${options.exportFormat}${templateSuffix})`,
      exportFormat: options.exportFormat,
      content,
      validationStatus: finding.validationStatus,
    });

    this.auditRepo.log({
      programId: finding.programId,
      actorId: options.actorId ?? 'usr_lead_01',
      action: 'REPORT_GENERATED',
      resourceType: 'REPORT',
      resourceId: saved.id,
      outcome: 'SUCCESS',
      details: {
        findingId: finding.id,
        exportFormat: options.exportFormat,
        validationStatus: finding.validationStatus,
        evidenceCount: linkedEvidence.length,
      },
    });

    return saved;
  }
}
