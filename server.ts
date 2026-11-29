import 'dotenv/config';
import express, { type Router } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateServerEnv, type ValidatedServerEnv } from './src/config/env.ts';
import { opsRouter } from './src/ops/router.ts';
import { portalRouter } from './src/portal/api/router.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface CreateAppOptions {
  isProduction?: boolean;
  rootDir?: string;
  portalRouter?: Router;
  opsRouter?: Router;
  extraApiRouter?: Router;
}

export async function createApp(options: CreateAppOptions = {}) {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  const rootDir = options.rootDir ?? __dirname;
  const app = express();

  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.use(express.json({ limit: '64kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'raas' });
  });

  // Customer Portal API routes
  app.use('/api', options.portalRouter ?? portalRouter);

  // Strictly isolated Internal Operations API routes
  app.use('/api/ops', options.opsRouter ?? opsRouter);

  if (options.extraApiRouter) {
    app.use('/api', options.extraApiRouter);
  }

  // Unmatched /api/* requests must always return JSON 404 rather than falling through to Vite/SPA HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({
      error: 'المسار المطلوب غير موجود.',
      code: 'API_NOT_FOUND',
    });
  });

  // Centralized /api/* JSON error handler (catches express.json() 400/413 and router-forwarded errors)
  app.use(
    '/api',
    (
      err: unknown,
      _req: express.Request,
      res: express.Response,
      next: express.NextFunction,
    ) => {
      if (res.headersSent) {
        return next(err);
      }

      res.setHeader('Cache-Control', 'no-store');

      const errObj =
        typeof err === 'object' && err !== null
          ? (err as { status?: unknown; statusCode?: unknown; type?: unknown })
          : null;
      const rawStatus =
        typeof errObj?.status === 'number'
          ? errObj.status
          : typeof errObj?.statusCode === 'number'
            ? errObj.statusCode
            : undefined;
      const errType = typeof errObj?.type === 'string' ? errObj.type : undefined;

      if ((err instanceof SyntaxError && rawStatus === 400) || errType === 'entity.parse.failed') {
        return res.status(400).json({
          error: 'تنسيق بيانات الطلب غير صالح.',
          code: 'INVALID_JSON',
        });
      }

      if (rawStatus === 413 || errType === 'entity.too.large') {
        return res.status(413).json({
          error: 'حجم بيانات الطلب يتجاوز الحد المسموح به.',
          code: 'PAYLOAD_TOO_LARGE',
        });
      }

      const safeErrName = err instanceof Error ? err.name : 'UnknownError';
      console.error('Unhandled /api error:', {
        name: safeErrName,
        status: rawStatus ?? 500,
        type: errType ?? null,
      });

      return res.status(500).json({
        error: 'حدث خطأ داخلي في الخادم. يرجى المحاولة لاحقاً.',
        code: 'INTERNAL_SERVER_ERROR',
      });
    },
  );

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.locals.viteServer = vite;
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(rootDir, 'dist');
    const indexPath = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) {
        return next();
      }
      if (fs.existsSync(indexPath)) {
        return res.sendFile(indexPath);
      }
      return res.status(404).send('Application build not found.');
    });
  }

  return app;
}

export interface StartServerOptions {
  env?: NodeJS.ProcessEnv;
  rootDir?: string;
}

export async function startServer(options: StartServerOptions = {}): Promise<{
  config: ValidatedServerEnv;
  close: () => Promise<void>;
}> {
  const rootDir = options.rootDir ?? __dirname;
  const config = validateServerEnv({
    env: options.env ?? process.env,
    rootDir,
  });

  const app = await createApp({
    isProduction: config.isProduction,
    rootDir,
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const listener = app.listen(config.port, '0.0.0.0', () => {
      console.log(`RaaS server listening on http://0.0.0.0:${config.port}`);
      resolve(listener);
    });
  });

  return {
    config,
    close: async () => {
      const viteServer = app.locals.viteServer as { close?: () => Promise<void> } | undefined;
      if (viteServer?.close) {
        await viteServer.close();
      }
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

const isDirectExecution =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  startServer().catch((error) => {
    console.error(
      'Failed to start RaaS server:',
      error instanceof Error ? error.message : 'Configuration error',
    );
    process.exit(1);
  });
}
