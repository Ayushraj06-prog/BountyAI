import { GoogleGenAI, Type } from '@google/genai';
import type { AiProviderType } from '../../shared/types.ts';
import type { AppConfig } from '../config.ts';

export interface StructuredLlmRequest {
  provider: AiProviderType;
  model?: string;
  systemInstruction: string;
  userPrompt: string;
  schemaKind?: 'analysis' | 'help';
}

export interface StructuredLlmResponse {
  providerUsed: AiProviderType;
  modelUsed: string;
  rawJsonText: string;
}

const DEFAULT_GEMINI_MODEL = 'gemini-4-hydrogen';
const DEFAULT_OLLAMA_MODEL = 'llama3.1:8b';

const ALLOWED_OLLAMA_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function validateSafeLocalOllamaUrl(baseUrl: string): string {
  const parsed = new URL(baseUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Ollama base URL must use http or https.');
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!ALLOWED_OLLAMA_HOSTS.has(host)) {
    throw new Error(
      `Local Ollama URL host "${host}" is blocked by SSRF guard. Only loopback hosts (127.0.0.1, localhost, ::1) are permitted.`,
    );
  }
  return parsed.origin;
}

const ANALYSIS_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    epistemicClassification: {
      type: Type.STRING,
      description: 'Must be one of OBSERVED_EVIDENCE, AI_INTERPRETATION, HYPOTHESIS, UNVERIFIED_FINDING',
    },
    confidenceScore: {
      type: Type.NUMBER,
      description: 'Calibrated confidence between 0.0 and 0.95 (never 1.0 without human validation)',
    },
    summary: { type: Type.STRING },
    observedEvidence: { type: Type.ARRAY, items: { type: Type.STRING } },
    aiInterpretation: { type: Type.ARRAY, items: { type: Type.STRING } },
    hypotheses: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          title: { type: Type.STRING },
          category: { type: Type.STRING },
          cweId: { type: Type.STRING },
          likelihood: { type: Type.STRING },
          reasoning: { type: Type.STRING },
        },
        required: ['title', 'category', 'cweId', 'likelihood', 'reasoning'],
      },
    },
    falsePositiveIndicators: { type: Type.ARRAY, items: { type: Type.STRING } },
    missingEvidence: { type: Type.ARRAY, items: { type: Type.STRING } },
    safeManualVerificationSteps: { type: Type.ARRAY, items: { type: Type.STRING } },
    potentialImpact: { type: Type.STRING },
    remediationGuidance: { type: Type.ARRAY, items: { type: Type.STRING } },
  },
  required: [
    'epistemicClassification',
    'confidenceScore',
    'summary',
    'observedEvidence',
    'aiInterpretation',
    'hypotheses',
    'falsePositiveIndicators',
    'missingEvidence',
    'safeManualVerificationSteps',
    'potentialImpact',
    'remediationGuidance',
  ],
};

const HELP_GUIDE_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    answer: {
      type: Type.STRING,
      description: 'Friendly, plain-English explanation that directly helps the user get unstuck.',
    },
    stepByStep: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: '2 to 5 short, concrete click-by-click steps inside BountyAI.',
    },
    suggestedNavigation: {
      type: Type.OBJECT,
      nullable: true,
      properties: {
        section: {
          type: Type.STRING,
          description:
            'One of: overview, programs, scope, authorization, assets, endpoints, hunting, vulnerabilities, ai, agents, evidence, reports, audit, settings',
        },
        label: { type: Type.STRING },
        reason: { type: Type.STRING },
      },
      required: ['section', 'label', 'reason'],
    },
    followUpQuestions: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: '2 to 3 helpful next questions the user might want to click.',
    },
  },
  required: ['answer', 'stepByStep', 'followUpQuestions'],
};

/**
 * Unified server-side LLM abstraction supporting Cloud AI (Gemini via @google/genai)
 * and Local AI (Ollama loopback inference) with retries and strict JSON output.
 */
export class UnifiedLlmClient {
  private readonly config: AppConfig;
  private geminiClient: GoogleGenAI | null = null;

  constructor(config: AppConfig) {
    this.config = config;
  }

  public isCloudConfigured(): boolean {
    const key = process.env.GEMINI_API_KEY?.trim();
    return Boolean(key && key !== 'MY_GEMINI_API_KEY');
  }

  private getGeminiClient(): GoogleGenAI {
    if (!this.isCloudConfigured()) {
      throw new Error(
        'Cloud AI is not configured. Set GEMINI_API_KEY in Settings > Secrets, or switch to Local Ollama.',
      );
    }
    if (!this.geminiClient) {
      this.geminiClient = new GoogleGenAI({
        apiKey: process.env.GEMINI_API_KEY,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });
    }
    return this.geminiClient;
  }

  public async generateStructuredJson(req: StructuredLlmRequest): Promise<StructuredLlmResponse> {
    if (req.provider === 'ollama') {
      return this.callOllama(req);
    }
    return this.callGemini(req);
  }

  private async callGemini(req: StructuredLlmRequest): Promise<StructuredLlmResponse> {
    const ai = this.getGeminiClient();
    const model = req.model?.trim() || DEFAULT_GEMINI_MODEL;
    let lastError: unknown;

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const response = await ai.models.generateContent({
          model,
          contents: req.userPrompt,
          config: {
            systemInstruction: req.systemInstruction,
            responseMimeType: 'application/json',
            responseSchema:
              req.schemaKind === 'help' ? HELP_GUIDE_RESPONSE_SCHEMA : ANALYSIS_RESPONSE_SCHEMA,
          },
        });
        const text = (response.text ?? '').trim();
        if (!text) {
          throw new Error('Cloud AI returned an empty structured response.');
        }
        return {
          providerUsed: 'gemini',
          modelUsed: model,
          rawJsonText: text,
        };
      } catch (err) {
        lastError = err;
        if (attempt === 0) await sleep(600);
      }
    }

    const message = lastError instanceof Error ? lastError.message : 'Cloud AI request failed.';
    throw new Error(message);
  }

  private async callOllama(req: StructuredLlmRequest): Promise<StructuredLlmResponse> {
    const safeOrigin = validateSafeLocalOllamaUrl(this.config.ollamaBaseUrl);
    const model = req.model?.trim() || DEFAULT_OLLAMA_MODEL;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);

    try {
      const response = await fetch(`${safeOrigin}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model,
          stream: false,
          format: 'json',
          messages: [
            { role: 'system', content: req.systemInstruction },
            { role: 'user', content: req.userPrompt },
          ],
        }),
      });

      if (!response.ok) {
        throw new Error(`Local Ollama responded with HTTP ${response.status}. Ensure Ollama is running and model "${model}" is pulled.`);
      }

      const data = (await response.json()) as { message?: { content?: string } };
      const text = (data.message?.content ?? '').trim();
      if (!text) {
        throw new Error('Local Ollama returned an empty JSON payload.');
      }

      return {
        providerUsed: 'ollama',
        modelUsed: model,
        rawJsonText: text,
      };
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new Error('Local Ollama request timed out after 30 seconds.');
      }
      throw new Error(
        `Unable to reach Local Ollama at ${safeOrigin}: ${err instanceof Error ? err.message : 'Connection failed'}.`,
      );
    } finally {
      clearTimeout(timer);
    }
  }
}
