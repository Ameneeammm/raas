import { Router } from 'express';
import { createOpsRateLimiters } from '../auth/rateLimit.ts';
import {
  createRequireInternalOperator,
  type OperatorAuthMiddlewareDeps,
  type OperatorAuthRequest,
} from './middleware.ts';

export function createOpsRouter(deps: OperatorAuthMiddlewareDeps = {}) {
  const rateLimiters = deps.rateLimiters ?? createOpsRateLimiters();
  const requireInternalOperator = createRequireInternalOperator({
    ...deps,
    rateLimiters,
  });

  const router = Router();
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  router.use(requireInternalOperator);

  router.get('/me', (req: OperatorAuthRequest, res) => {
    res.json({
      operator: req.operator,
      phase: 'phase-0-foundation',
    });
  });

  return router;
}

export const opsRouter = createOpsRouter();
