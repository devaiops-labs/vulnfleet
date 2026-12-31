import { Module } from '@nestjs/common';
import { ApiTokenAuthenticator } from './api-token-authenticator.js';
import { ApiTokensController } from './api-tokens.controller.js';
import { ApiTokensRepository } from './api-tokens.repository.js';
import { ApiTokensService } from './api-tokens.service.js';

@Module({
  controllers: [ApiTokensController],
  providers: [ApiTokensRepository, ApiTokensService, ApiTokenAuthenticator],
  exports: [ApiTokenAuthenticator],
})
export class ApiTokensModule {}
