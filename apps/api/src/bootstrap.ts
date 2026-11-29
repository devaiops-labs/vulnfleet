import 'reflect-metadata';
import type { IncomingMessage } from 'node:http';
import type { INestApplication } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import helmet from 'helmet';
import { Logger } from 'nestjs-pino';
import { BRAND } from '@vulnfleet/shared';
import { ProblemDetailsFilter } from './common/problem-details.filter.js';
import { ENV } from './config/config.module.js';
import { loadEnv, type Env } from './config/env.js';
import { httpMetricsMiddleware } from './metrics/http-metrics.middleware.js';
import { MetricsService } from './metrics/metrics.service.js';

export const API_PREFIX = 'api/v1';

/** Applies the HTTP concerns shared by the api and collector processes. */
export function configureHttp(app: NestExpressApplication, env: Env, withApi: boolean): void {
  app.disable('x-powered-by');
  app.set('trust proxy', env.TRUST_PROXY_HOPS);
  app.use(helmet());
  app.useGlobalFilters(new ProblemDetailsFilter());
  app.enableShutdownHooks();

  if (withApi) {
    if (env.METRICS_ENABLED) app.use(httpMetricsMiddleware(app.get(MetricsService)));
    app.setGlobalPrefix(API_PREFIX, { exclude: ['health/live', 'health/ready', 'metrics'] });
    // Branding images are uploaded as raw bytes (any declared type: the service checks the
    // bytes themselves). The parser limit is above the service limit, which answers 413.
    const uploads = `/${API_PREFIX}/admin/branding/assets/`;
    app.useBodyParser('raw', {
      type: (request: IncomingMessage) => request.url?.startsWith(uploads) ?? false,
      limit: '1mb',
    });
    if (env.API_DOCS_ENABLED) {
      const document = SwaggerModule.createDocument(
        app,
        new DocumentBuilder()
          .setTitle(`${BRAND.name} API`)
          .setDescription(BRAND.tagline)
          .setVersion(env.APP_VERSION)
          .build(),
      );
      SwaggerModule.setup('api/docs', app, document, {
        jsonDocumentUrl: 'api/docs/openapi.json',
      });
    }
  }
}

export async function startHttp(
  module: unknown,
  component: 'api' | 'collector',
): Promise<INestApplication> {
  process.env['VULNFLEET_COMPONENT'] = component;
  // Fail fast, before Nest starts, with a readable message.
  const env = loadEnv();
  const app = await NestFactory.create<NestExpressApplication>(module as never, {
    bufferLogs: true,
  });
  app.useLogger(app.get(Logger));
  configureHttp(app, app.get<Env>(ENV), component === 'api');
  const port = component === 'api' ? env.API_PORT : env.COLLECTOR_HEALTH_PORT;
  await app.listen(port, env.HOST);
  app.get(Logger).log(`${BRAND.name} ${component} listening on port ${port}`, 'Bootstrap');
  return app;
}

export function runMain(start: () => Promise<unknown>): void {
  start().catch((error: unknown) => {
    // The logger may not exist yet; write a single structured line to stderr.
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${JSON.stringify({ level: 'fatal', msg: message })}\n`);
    process.exit(1);
  });
}
