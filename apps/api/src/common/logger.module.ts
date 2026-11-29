import { Module } from '@nestjs/common';
import { LoggerModule as PinoLoggerModule } from 'nestjs-pino';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';

/** Paths that must never reach the logs. */
export const REDACTED_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-csrf-token"]',
  'res.headers["set-cookie"]',
  '*.token',
  '*.password',
  '*.secret',
  '*.clientSecret',
];

/** Query parameters that carry one-time credentials (OIDC callback). */
const SENSITIVE_QUERY = new Set(['code', 'state', 'session_state', 'id_token_hint']);

/** Request log entries keep the path and only harmless query parameters. */
export function sanitizeRequestUrl(url: string | undefined): string | undefined {
  if (!url?.includes('?')) return url;
  const [path, query] = [url.slice(0, url.indexOf('?')), url.slice(url.indexOf('?') + 1)];
  const params = new URLSearchParams(query);
  for (const key of [...params.keys()]) {
    if (SENSITIVE_QUERY.has(key)) params.set(key, '[REDACTED]');
  }
  const rest = params.toString();
  return rest ? `${path}?${rest}` : path;
}

@Module({
  imports: [
    PinoLoggerModule.forRootAsync({
      inject: [ENV],
      useFactory: (env: Env) => ({
        pinoHttp: {
          level: env.LOG_LEVEL,
          redact: { paths: REDACTED_PATHS, censor: '[REDACTED]' },
          serializers: {
            req: (req: { url?: string; query?: Record<string, unknown> }) => {
              if (req.url) req.url = sanitizeRequestUrl(req.url) ?? req.url;
              if (req.query) {
                req.query = Object.fromEntries(
                  Object.entries(req.query).map(([key, value]) => [
                    key,
                    SENSITIVE_QUERY.has(key) ? '[REDACTED]' : value,
                  ]),
                );
              }
              return req;
            },
          },
          base: { service: process.env['VULNFLEET_COMPONENT'] ?? 'api', version: env.APP_VERSION },
          autoLogging: {
            ignore: (req) => req.url?.startsWith('/health/') ?? false,
          },
          ...(env.NODE_ENV === 'development'
            ? { transport: { target: 'pino-pretty', options: { singleLine: true } } }
            : {}),
        },
      }),
    }),
  ],
})
export class LoggerModule {}
