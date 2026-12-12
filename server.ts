import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { loadConfig } from './src/server/config.ts';
import { BountyDatabase } from './src/server/db/database.ts';
import { createServerContainer } from './src/server/app.ts';

async function startServer(): Promise<void> {
  const config = loadConfig();
  const database = new BountyDatabase(config.dbPath);
  database.seedDefaultsIfEmpty();

  const { app } = createServerContainer(database);

  const isProd = config.env === 'production';
  const distPath = path.resolve(process.cwd(), 'dist');

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distPath)) {
    app.use(express.static(distPath));
    app.use((req, res, next) => {
      if (req.method === 'GET' && !req.path.startsWith('/api')) {
        res.sendFile(path.join(distPath, 'index.html'));
        return;
      }
      next();
    });
  }

  app.listen(config.port, '0.0.0.0', () => {
    console.log(`BountyAI server listening on http://0.0.0.0:${config.port} (db: ${config.dbPath})`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start BountyAI server:', err);
  process.exit(1);
});
