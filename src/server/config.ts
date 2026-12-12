import path from 'node:path';
import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  BOUNTYAI_ENV: z.enum(['development', 'test', 'production']).optional(),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  BOUNTYAI_DB_PATH: z.string().min(1).default('./data/bountyai.sqlite'),
  BOUNTYAI_DEFAULT_RATE_LIMIT_PER_MIN: z.coerce.number().int().min(1).max(10000).default(60),
  BOUNTYAI_DEFAULT_REQUEST_BUDGET: z.coerce.number().int().min(1).max(1000000).default(5000),
  OLLAMA_BASE_URL: z.string().url().default('http://127.0.0.1:11434'),
});

export interface AppConfig {
  env: 'development' | 'test' | 'production';
  port: number;
  dbPath: string;
  defaultRateLimitPerMin: number;
  defaultRequestBudget: number;
  ollamaBaseUrl: string;
}

export function loadConfig(envSource: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.parse(envSource);
  const env = parsed.BOUNTYAI_ENV ?? parsed.NODE_ENV;
  const dbPath =
    parsed.BOUNTYAI_DB_PATH === ':memory:'
      ? ':memory:'
      : path.resolve(process.cwd(), parsed.BOUNTYAI_DB_PATH);

  return {
    env,
    port: parsed.PORT,
    dbPath,
    defaultRateLimitPerMin: parsed.BOUNTYAI_DEFAULT_RATE_LIMIT_PER_MIN,
    defaultRequestBudget: parsed.BOUNTYAI_DEFAULT_REQUEST_BUDGET,
    ollamaBaseUrl: parsed.OLLAMA_BASE_URL,
  };
}
