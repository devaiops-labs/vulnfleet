import type { NextFunction, Request, Response } from 'express';
import type { MetricsService } from './metrics.service.js';

const UNTRACKED = new Set(['/metrics', '/health/live', '/health/ready']);

/**
 * The route label is the matched route template (e.g. /api/v1/clusters/:id), never the
 * request path, so ids and query strings never reach a label. Unmatched requests share
 * one label value.
 */
export function routeLabel(request: Request): string {
  const matched = (request as { route?: { path?: unknown } }).route;
  const route = matched?.path;
  // Wildcard routes are catch-alls (the Problem Details 404 handler): not a real route.
  if (typeof route !== 'string' || route.includes('*')) return 'unmatched';
  return `${request.baseUrl}${route}`;
}

export function httpMetricsMiddleware(metrics: MetricsService) {
  return (request: Request, response: Response, next: NextFunction): void => {
    if (UNTRACKED.has(request.path)) {
      next();
      return;
    }
    const started = process.hrtime.bigint();
    response.once('finish', () => {
      const seconds = Number(process.hrtime.bigint() - started) / 1e9;
      metrics.recordHttp(request.method, routeLabel(request), response.statusCode, seconds);
    });
    next();
  };
}
