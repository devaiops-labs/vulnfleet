import { Module } from '@nestjs/common';
import { AccessModule } from './access/access.module.js';
import { AuditModule } from './audit/audit.module.js';
import { AuthModule } from './auth/auth.module.js';
import { BrandingModule } from './branding/branding.module.js';
import { ClustersModule } from './clusters/clusters.module.js';
import { LoggerModule } from './common/logger.module.js';
import { ConfigModule } from './config/config.module.js';
import { CryptoModule } from './crypto/crypto.module.js';
import { DashboardModule } from './dashboard/dashboard.module.js';
import { EmailModule } from './email/email.module.js';
import { GroupsModule } from './groups/groups.module.js';
import { HealthModule } from './health/health.module.js';
import { MetricsModule } from './metrics/metrics.module.js';
import { PrismaModule } from './prisma/prisma.module.js';
import { SbomModule } from './sbom/sbom.module.js';
import { SecretsModule } from './secrets/secrets.module.js';
import { ConfigAuditModule } from './config-audit/config-audit.module.js';
import { SettingsModule } from './settings/settings.module.js';
import { SsoModule } from './sso/sso.module.js';

/** HTTP API. Domain modules (clusters, reports, auth, ...) are added per phase. */
@Module({
  imports: [
    ConfigModule,
    LoggerModule,
    PrismaModule,
    CryptoModule,
    SsoModule,
    AuthModule,
    AccessModule,
    AuditModule,
    HealthModule,
    MetricsModule.forRoot('api'),
    ClustersModule,
    DashboardModule,
    SbomModule,
    SecretsModule,
    ConfigAuditModule,
    GroupsModule,
    BrandingModule,
    SettingsModule,
    EmailModule,
  ],
})
export class AppModule {}
