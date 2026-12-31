import { Inject, Injectable } from '@nestjs/common';
import type { Principal } from '../auth/principal.js';
import { ALL_SCOPE, scopeFromGrants, type AccessScope, type Grant } from './access-scope.js';

/** Loads the grants of a user or an API token (union over their groups). */
export interface GrantSource {
  grantsForApiToken(tokenId: string): Promise<readonly Grant[]>;
  grantsForUser(userId: string): Promise<readonly Grant[]>;
}
export const GRANT_SOURCE = Symbol('GRANT_SOURCE');

@Injectable()
export class AccessScopeService {
  constructor(@Inject(GRANT_SOURCE) private readonly grants: GrantSource) {}

  async resolve(principal: Principal): Promise<AccessScope> {
    if (principal.isPlatformAdmin) return ALL_SCOPE;
    if (principal.devGrants) return scopeFromGrants(principal.devGrants);
    if (principal.apiToken) {
      return principal.apiToken.allClusters
        ? ALL_SCOPE
        : scopeFromGrants(await this.grants.grantsForApiToken(principal.apiToken.id));
    }
    if (!principal.userId) return scopeFromGrants([]);
    return scopeFromGrants(await this.grants.grantsForUser(principal.userId));
  }
}
