import { Inject, Module, type OnApplicationBootstrap } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { AdminSsoController } from '../sso/sso.controller.js';
import { SsoSettingsService } from '../sso/sso-settings.service.js';
import { ApiTokensModule } from '../api-tokens/api-tokens.module.js';
import { UsersModule } from '../users/users.module.js';
import { AuthController } from './auth.controller.js';
import { AuthGuard } from './auth.guard.js';
import { LocalAuthService } from './local-auth.service.js';
import { OidcFlowsRepository } from './oidc-flows.repository.js';
import { OidcService } from './oidc.service.js';

@Module({
  imports: [UsersModule, ApiTokensModule],
  controllers: [AuthController, AdminSsoController],
  providers: [
    AuthGuard,
    { provide: APP_GUARD, useExisting: AuthGuard },
    LocalAuthService,
    OidcFlowsRepository,
    OidcService,
  ],
})
export class AuthModule implements OnApplicationBootstrap {
  constructor(
    @Inject(AuthGuard) private readonly guard: AuthGuard,
    @Inject(SsoSettingsService) private readonly sso: SsoSettingsService,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    this.guard.logMode();
    // Upgrade from 0.2: OIDC_* variables become database settings, once.
    await this.sso.importFromEnvironment();
  }
}
