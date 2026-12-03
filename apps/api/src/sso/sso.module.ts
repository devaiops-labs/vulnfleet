import { Global, Module } from '@nestjs/common';
import { SsoSettingsService } from './sso-settings.service.js';
import { SsoRepository } from './sso.repository.js';

/**
 * Single sign-on settings. Global: sessions, sign-in, and the command-line tool read them.
 * The admin controller is registered by the HTTP app only (AuthModule).
 */
@Global()
@Module({
  providers: [SsoRepository, SsoSettingsService],
  exports: [SsoSettingsService],
})
export class SsoModule {}
