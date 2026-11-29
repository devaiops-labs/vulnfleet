import { Global, Module } from '@nestjs/common';
import { AccessScopeService, GRANT_SOURCE } from './access-scope.service.js';
import { GrantsRepository } from './grants.repository.js';

@Global()
@Module({
  providers: [AccessScopeService, { provide: GRANT_SOURCE, useClass: GrantsRepository }],
  exports: [AccessScopeService],
})
export class AccessModule {}
