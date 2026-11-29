import { Inject, Module, type OnApplicationBootstrap } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { UsersModule } from '../users/users.module.js';
import { AuthController } from './auth.controller.js';
import { AuthGuard } from './auth.guard.js';
import { LocalAuthService } from './local-auth.service.js';
import { OidcFlowsRepository } from './oidc-flows.repository.js';
import { OidcService } from './oidc.service.js';

@Module({
  imports: [UsersModule],
  controllers: [AuthController],
  providers: [
    AuthGuard,
    { provide: APP_GUARD, useExisting: AuthGuard },
    LocalAuthService,
    OidcFlowsRepository,
    OidcService,
  ],
})
export class AuthModule implements OnApplicationBootstrap {
  constructor(@Inject(AuthGuard) private readonly guard: AuthGuard) {}

  onApplicationBootstrap(): void {
    this.guard.logMode();
  }
}
