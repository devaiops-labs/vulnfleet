import type { Server } from 'node:http';
import type { INestApplication } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import { AppModule } from '../../src/app.module.js';
import { configureHttp } from '../../src/bootstrap.js';
import { ENV } from '../../src/config/config.module.js';
import { testEnv } from './test-env.js';

export interface TestApp {
  app: INestApplication;
  server: Server;
}

/** Boots the real HTTP application against the given database. */
export async function createTestApp(
  databaseUrl: string,
  overrides: Record<string, string> = {},
): Promise<TestApp> {
  const env = testEnv({ DATABASE_URL: databaseUrl, ...overrides });
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(ENV)
    .useValue(env)
    .compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>({ logger: false });
  configureHttp(app, env, true);
  await app.init();
  return { app, server: app.getHttpServer() };
}
