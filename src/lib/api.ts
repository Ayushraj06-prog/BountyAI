import type {
  ApprovalRequest,
  AuditLogEntry,
  AuthorizationCheckRequest,
  AuthorizationDecision,
  AuthorizationStatus,
  OverviewMetrics,
  PolicyParseResult,
  Program,
  ProgramPolicy,
  ProgramSummary,
  ScopeRule,
  ScopeRuleAction,
  ScopeRuleType,
} from '../shared/types.ts';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  const payload = (await response.json().catch(() => ({}))) as { error?: string } & T;
  if (!response.ok) {
    throw new Error(payload.error || `Request failed with status ${response.status}`);
  }
  return payload;
}

export const api = {
  getOverview: () => requestJson<OverviewMetrics>('/api/overview'),

  listPrograms: async (): Promise<ProgramSummary[]> => {
    const res = await requestJson<{ programs: ProgramSummary[] }>('/api/programs');
    return res.programs;
  },

  createProgram: async (body: {
    name: string;
    platform: string;
    description: string;
    authorizationStatus: AuthorizationStatus;
    rateLimitPerMinute: number;
    requestBudget: number;
    allowLocalLab: boolean;
    safeHarborUrl: string;
  }): Promise<Program> => {
    const res = await requestJson<{ program: Program }>('/api/programs', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.program;
  },

  updateProgram: async (
    id: string,
    patch: Partial<{
      name: string;
      platform: string;
      description: string;
      authorizationStatus: AuthorizationStatus;
      rateLimitPerMinute: number;
      requestBudget: number;
      requestsConsumed: number;
      allowLocalLab: boolean;
      safeHarborUrl: string;
    }>,
  ): Promise<Program> => {
    const res = await requestJson<{ program: Program }>(`/api/programs/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    });
    return res.program;
  },

  deleteProgram: (id: string) =>
    requestJson<{ deleted: boolean }>(`/api/programs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  addScopeRule: async (
    programId: string,
    body: {
      action: ScopeRuleAction;
      ruleType: ScopeRuleType;
      pattern: string;
      notes?: string;
    },
  ): Promise<ScopeRule> => {
    const res = await requestJson<{ rule: ScopeRule }>(
      `/api/programs/${encodeURIComponent(programId)}/scope`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    );
    return res.rule;
  },

  toggleScopeRule: async (
    programId: string,
    ruleId: string,
    isActive: boolean,
  ): Promise<ScopeRule> => {
    const res = await requestJson<{ rule: ScopeRule }>(
      `/api/programs/${encodeURIComponent(programId)}/scope/${encodeURIComponent(ruleId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ isActive }),
      },
    );
    return res.rule;
  },

  deleteScopeRule: (programId: string, ruleId: string) =>
    requestJson<{ deleted: boolean }>(
      `/api/programs/${encodeURIComponent(programId)}/scope/${encodeURIComponent(ruleId)}`,
      { method: 'DELETE' },
    ),

  parsePolicyPreview: (programId: string, rawPolicyText: string) =>
    requestJson<PolicyParseResult>(
      `/api/programs/${encodeURIComponent(programId)}/policy/parse`,
      {
        method: 'POST',
        body: JSON.stringify({ rawPolicyText }),
      },
    ),

  importPolicy: (programId: string, rawPolicyText: string, applyExtractedRules = true) =>
    requestJson<{
      policy: ProgramPolicy;
      parsed: PolicyParseResult;
      addedRules: ScopeRule[];
      skippedDuplicates: number;
      createdApprovals: number;
    }>(`/api/programs/${encodeURIComponent(programId)}/policy/import`, {
      method: 'POST',
      body: JSON.stringify({ rawPolicyText, applyExtractedRules }),
    }),

  resolveAmbiguityFlag: async (programId: string, flagId: string): Promise<ProgramPolicy> => {
    const res = await requestJson<{ policy: ProgramPolicy }>(
      `/api/programs/${encodeURIComponent(programId)}/policy/flags/${encodeURIComponent(flagId)}/resolve`,
      { method: 'POST' },
    );
    return res.policy;
  },

  checkAuthorization: async (body: AuthorizationCheckRequest): Promise<AuthorizationDecision> => {
    const res = await requestJson<{ decision: AuthorizationDecision }>('/api/authorization/check', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.decision;
  },

  listApprovals: async (status?: 'PENDING' | 'APPROVED' | 'REJECTED'): Promise<ApprovalRequest[]> => {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    const res = await requestJson<{ approvals: ApprovalRequest[] }>(`/api/approvals${qs}`);
    return res.approvals;
  },

  createApproval: async (body: {
    programId: string;
    requestType: ApprovalRequest['requestType'];
    title: string;
    details: string;
    targetRef?: string;
  }): Promise<ApprovalRequest> => {
    const res = await requestJson<{ approval: ApprovalRequest }>('/api/approvals', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.approval;
  },

  decideApproval: async (
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    decisionNotes?: string,
  ): Promise<ApprovalRequest> => {
    const res = await requestJson<{ approval: ApprovalRequest }>(
      `/api/approvals/${encodeURIComponent(id)}/decision`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, decisionNotes }),
      },
    );
    return res.approval;
  },

  listAuditLogs: async (filters?: {
    programId?: string;
    outcome?: string;
    limit?: number;
  }): Promise<AuditLogEntry[]> => {
    const params = new URLSearchParams();
    if (filters?.programId) params.set('programId', filters.programId);
    if (filters?.outcome) params.set('outcome', filters.outcome);
    if (filters?.limit) params.set('limit', String(filters.limit));
    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await requestJson<{ logs: AuditLogEntry[] }>(`/api/audit-logs${qs}`);
    return res.logs;
  },
};
