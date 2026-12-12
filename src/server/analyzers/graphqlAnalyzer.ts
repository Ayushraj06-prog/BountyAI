import type {
  FindingSeverity,
  GraphqlAnalysisResult,
  GraphqlOperationSummary,
} from '../../shared/types.ts';

interface IntrospectionTypeRef {
  kind?: string;
  name?: string | null;
  ofType?: IntrospectionTypeRef | null;
}

interface IntrospectionField {
  name: string;
  args?: Array<{ name: string; type?: IntrospectionTypeRef }>;
  type?: IntrospectionTypeRef;
}

interface IntrospectionType {
  kind?: string;
  name?: string;
  fields?: IntrospectionField[] | null;
}

interface IntrospectionSchema {
  queryType?: { name?: string | null } | null;
  mutationType?: { name?: string | null } | null;
  subscriptionType?: { name?: string | null } | null;
  types?: IntrospectionType[];
}

const OBJECT_REF_ARG_RE =
  /^(?:id|uid|uuid|user_?id|account_?id|org_?id|organization_?id|tenant_?id|team_?id|invoice_?id|order_?id|document_?id|file_?id|member_?id|project_?id|customer_?id)$/i;

const PRIVILEGED_OP_RE =
  /(?:admin|role|permission|impersonat|promote|demote|delete|remove|purge|export|billing|payout|transfer|refund|reset|invite|token|apikey|secret|config|setting|internal|debug|audit)/i;

const SENSITIVE_FIELD_PATTERNS: Array<{ regex: RegExp; category: string }> = [
  { regex: /(?:password|passhash|password_?hash|salt|totp|mfa_?secret|recovery_?code)/i, category: 'Credentials / Auth Secret' },
  { regex: /(?:api_?key|access_?token|refresh_?token|session_?token|private_?key|jwt|secret)/i, category: 'API Key / Token' },
  { regex: /(?:ssn|social_?security|tax_?id|tin|passport|national_?id)/i, category: 'Government ID / PII' },
  { regex: /(?:iban|bank_?account|routing_?number|card_?number|cvv|stripe_?customer|payout)/i, category: 'Financial / Payment Data' },
  { regex: /(?:email|phone|mobile|address|dob|date_?of_?birth|ip_?address)/i, category: 'Personal PII' },
  { regex: /(?:is_?admin|role|permissions|scopes|internal_?notes)/i, category: 'Privilege / Internal Metadata' },
];

function unwrapTypeName(ref?: IntrospectionTypeRef | null): string {
  if (!ref) return 'Unknown';
  if (ref.kind === 'NON_NULL') return `${unwrapTypeName(ref.ofType)}!`;
  if (ref.kind === 'LIST') return `[${unwrapTypeName(ref.ofType)}]`;
  return ref.name || unwrapTypeName(ref.ofType) || 'Unknown';
}

function baseNamedType(typeStr: string): string {
  return typeStr.replace(/[\[\]!]/g, '').trim();
}

function parseSdlSchema(raw: string): {
  queryName: string;
  mutationName: string;
  subscriptionName: string;
  types: Array<{ name: string; fields: Array<{ name: string; args: Array<{ name: string; type: string }>; returnType: string }> }>;
} {
  const cleaned = raw
    .replace(/"""[\s\S]*?"""/g, '')
    .replace(/#[^\n]*/g, '');

  const types: Array<{
    name: string;
    fields: Array<{ name: string; args: Array<{ name: string; type: string }>; returnType: string }>;
  }> = [];

  const typeBlockRe = /\b(?:type|interface)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{([^}]*)\}/g;
  let match: RegExpExecArray | null;

  while ((match = typeBlockRe.exec(cleaned)) !== null) {
    const typeName = match[1];
    const body = match[2];
    const fields: Array<{ name: string; args: Array<{ name: string; type: string }>; returnType: string }> = [];

    const lines = body.split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('"') || line.startsWith('#')) continue;
      const fieldMatch = line.match(
        /^([A-Za-z_][A-Za-z0-9_]*)(?:\(([^)]*)\))?\s*:\s*([A-Za-z0-9_\[\]!]+)/,
      );
      if (!fieldMatch) continue;
      const fieldName = fieldMatch[1];
      const argsRaw = fieldMatch[2] ?? '';
      const returnType = fieldMatch[3];

      const args: Array<{ name: string; type: string }> = [];
      if (argsRaw.trim()) {
        for (const argPart of argsRaw.split(',')) {
          const argMatch = argPart.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_\[\]!]+)/);
          if (argMatch) {
            args.push({ name: argMatch[1], type: argMatch[2] });
          }
        }
      }
      fields.push({ name: fieldName, args, returnType });
    }

    types.push({ name: typeName, fields });
  }

  return {
    queryName: 'Query',
    mutationName: 'Mutation',
    subscriptionName: 'Subscription',
    types,
  };
}

/**
 * Passively analyzes a GraphQL Introspection JSON or SDL schema for
 * high-value authorization, IDOR/BOLA, sensitive field exposure, and circular query nesting risks.
 */
export function analyzeGraphqlSchema(rawInput: string): GraphqlAnalysisResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Paste a GraphQL Introspection JSON or .graphql SDL schema to analyze.');
  }

  let formatDetected: 'INTROSPECTION_JSON' | 'SDL' = 'SDL';
  let queryName = 'Query';
  let mutationName = 'Mutation';
  let subscriptionName = 'Subscription';
  let normalizedTypes: Array<{
    name: string;
    fields: Array<{ name: string; args: Array<{ name: string; type: string }>; returnType: string }>;
  }> = [];

  if (trimmed.startsWith('{')) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      throw new Error('Invalid JSON input. Expected GraphQL introspection JSON or SDL text.');
    }

    const schemaObj = (
      (parsed.data as Record<string, unknown> | undefined)?.__schema ??
      parsed.__schema ??
      parsed
    ) as IntrospectionSchema;

    if (!Array.isArray(schemaObj.types)) {
      throw new Error('JSON does not contain a valid GraphQL "__schema.types" array.');
    }

    formatDetected = 'INTROSPECTION_JSON';
    queryName = schemaObj.queryType?.name || 'Query';
    mutationName = schemaObj.mutationType?.name || 'Mutation';
    subscriptionName = schemaObj.subscriptionType?.name || 'Subscription';

    normalizedTypes = schemaObj.types
      .filter((t) => t.name && !t.name.startsWith('__') && Array.isArray(t.fields))
      .map((t) => ({
        name: t.name!,
        fields: (t.fields ?? []).map((f) => ({
          name: f.name,
          args: (f.args ?? []).map((a) => ({
            name: a.name,
            type: unwrapTypeName(a.type),
          })),
          returnType: unwrapTypeName(f.type),
        })),
      }));
  } else {
    const sdl = parseSdlSchema(trimmed);
    if (sdl.types.length === 0) {
      throw new Error(
        'Could not parse any GraphQL types. Paste an Introspection JSON or SDL containing "type Query { ... }".',
      );
    }
    queryName = sdl.queryName;
    mutationName = sdl.mutationName;
    subscriptionName = sdl.subscriptionName;
    normalizedTypes = sdl.types;
  }

  const operations: GraphqlOperationSummary[] = [];
  const sensitiveTypeFields: Array<{ typeName: string; fieldName: string; category: string }> = [];
  const highRiskLeads: GraphqlAnalysisResult['highRiskLeads'] = [];

  // 1. Inspect non-root types for sensitive fields & build adjacency map for cycle detection
  const objectAdjacency = new Map<string, Array<{ field: string; target: string }>>();
  const userTypeNames = new Set(
    normalizedTypes
      .map((t) => t.name)
      .filter((n) => n !== queryName && n !== mutationName && n !== subscriptionName),
  );

  for (const typeDef of normalizedTypes) {
    if (typeDef.name === queryName || typeDef.name === mutationName || typeDef.name === subscriptionName) {
      continue;
    }

    const edges: Array<{ field: string; target: string }> = [];
    for (const f of typeDef.fields) {
      const targetBase = baseNamedType(f.returnType);
      if (userTypeNames.has(targetBase)) {
        edges.push({ field: f.name, target: targetBase });
      }
      for (const pat of SENSITIVE_FIELD_PATTERNS) {
        if (pat.regex.test(f.name)) {
          sensitiveTypeFields.push({
            typeName: typeDef.name,
            fieldName: f.name,
            category: pat.category,
          });
          break;
        }
      }
    }
    objectAdjacency.set(typeDef.name, edges);
  }

  // 2. Detect direct and 2-hop circular references (depth-limit DoS & batching lead)
  const circularNestingPaths: string[] = [];
  const seenCycles = new Set<string>();
  for (const [src, edges] of objectAdjacency.entries()) {
    for (const e1 of edges) {
      if (e1.target === src) {
        const key = `${src}.${e1.field}->${src}`;
        if (!seenCycles.has(key)) {
          seenCycles.add(key);
          circularNestingPaths.push(`${src}.${e1.field} -> ${src}`);
        }
        continue;
      }
      const nextEdges = objectAdjacency.get(e1.target) ?? [];
      for (const e2 of nextEdges) {
        if (e2.target === src) {
          const sortedPair = [src, e1.target].sort().join('<->');
          if (!seenCycles.has(sortedPair)) {
            seenCycles.add(sortedPair);
            circularNestingPaths.push(`${src}.${e1.field} -> ${e1.target}.${e2.field} -> ${src}`);
          }
        }
      }
    }
  }

  // 3. Classify root Queries, Mutations, Subscriptions
  const rootKinds: Array<{ typeName: string; kind: 'QUERY' | 'MUTATION' | 'SUBSCRIPTION' }> = [
    { typeName: queryName, kind: 'QUERY' },
    { typeName: mutationName, kind: 'MUTATION' },
    { typeName: subscriptionName, kind: 'SUBSCRIPTION' },
  ];

  let queryCount = 0;
  let mutationCount = 0;
  let subscriptionCount = 0;

  for (const root of rootKinds) {
    const typeDef = normalizedTypes.find((t) => t.name === root.typeName);
    if (!typeDef) continue;

    for (const field of typeDef.fields) {
      if (root.kind === 'QUERY') queryCount += 1;
      if (root.kind === 'MUTATION') mutationCount += 1;
      if (root.kind === 'SUBSCRIPTION') subscriptionCount += 1;

      const args = field.args.map((a) => ({
        name: a.name,
        type: a.type,
        isObjectRef: OBJECT_REF_ARG_RE.test(a.name) || a.type.replace(/!/g, '') === 'ID',
      }));

      const riskFlags: string[] = [];
      let riskSeverity: FindingSeverity = 'INFO';
      const hasObjectRef = args.some((a) => a.isObjectRef);
      const isPrivileged = PRIVILEGED_OP_RE.test(field.name);
      const returnBase = baseNamedType(field.returnType);
      const returnsSensitive = sensitiveTypeFields.some((sf) => sf.typeName === returnBase);

      if (root.kind === 'MUTATION' && isPrivileged) {
        riskFlags.push('Privileged / State-Changing Mutation (BFLA)');
        riskSeverity = 'HIGH';
      } else if (root.kind === 'MUTATION') {
        riskFlags.push('State-Changing Mutation');
        riskSeverity = 'MEDIUM';
      }

      if (hasObjectRef) {
        riskFlags.push('Object-Reference Argument (IDOR / BOLA)');
        if (riskSeverity !== 'HIGH') riskSeverity = 'HIGH';
      }

      if (returnsSensitive) {
        riskFlags.push(`Returns Type With Sensitive Fields (${returnBase})`);
        if (riskSeverity === 'INFO') riskSeverity = 'MEDIUM';
      }

      const safeCheckHint =
        root.kind === 'MUTATION' && isPrivileged
          ? `Test calling ${field.name} with a standard non-admin test account token to verify server-side role enforcement (BFLA).`
          : hasObjectRef
            ? `Capture ${field.name} as Account A, then replay with Account B's session token targeting Account A's owned ID to check object-level authorization (BOLA/IDOR).`
            : `Verify field-level authorization and confirm sensitive subfields on ${returnBase} are filtered for unauthorized roles.`;

      operations.push({
        kind: root.kind,
        name: field.name,
        args,
        returnType: field.returnType,
        riskFlags,
        riskSeverity,
        safeCheckHint,
      });

      if (riskSeverity === 'HIGH') {
        const isBfla = root.kind === 'MUTATION' && isPrivileged;
        highRiskLeads.push({
          title: isBfla
            ? `GraphQL Privileged Mutation Authorization Review: ${field.name}`
            : `GraphQL Object-Level Authorization (BOLA/IDOR) Review: ${field.name}`,
          category: isBfla ? 'Broken Function Level Authorization' : 'IDOR / BOLA',
          severity: 'HIGH',
          cweId: isBfla ? 'CWE-285' : 'CWE-639',
          operationName: field.name,
          reason: riskFlags.join('; '),
          safeVerification: safeCheckHint,
        });
      }
    }
  }

  if (circularNestingPaths.length > 0) {
    highRiskLeads.push({
      title: `GraphQL Circular Type Nesting Detected (${circularNestingPaths.length} cycle${circularNestingPaths.length === 1 ? '' : 's'})`,
      category: 'GraphQL Depth / Resource Exhaustion Risk',
      severity: 'MEDIUM',
      cweId: 'CWE-400',
      operationName: circularNestingPaths[0],
      reason: `Schema contains cyclic object references (${circularNestingPaths.slice(0, 3).join('; ')}). Confirm query depth limits and complexity budgets are enforced.`,
      safeVerification:
        'Check program policy before any rate/depth tests; verify in documentation or with a benign 3-level nested query whether query depth limiting is enforced.',
    });
  }

  const highCount = highRiskLeads.filter((l) => l.severity === 'HIGH').length;
  const summary = `Parsed ${formatDetected === 'INTROSPECTION_JSON' ? 'Introspection JSON' : 'SDL'} (${normalizedTypes.length} types: ${queryCount} queries, ${mutationCount} mutations, ${subscriptionCount} subscriptions). Identified ${highCount} high-priority auth/IDOR lead(s), ${sensitiveTypeFields.length} sensitive schema field(s), and ${circularNestingPaths.length} circular nesting path(s).`;

  return {
    formatDetected,
    typeCount: normalizedTypes.length,
    queryCount,
    mutationCount,
    subscriptionCount,
    operations,
    sensitiveTypeFields,
    circularNestingPaths,
    highRiskLeads,
    summary,
  };
}
