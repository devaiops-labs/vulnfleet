import { Inject, Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service.js';
import type { Grant } from './access-scope.js';
import type { GrantSource } from './access-scope.service.js';

/** Grants from the database: every grant of every group the user is a member of. */
@Injectable()
export class GrantsRepository implements GrantSource {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  grantsForUser(userId: string): Promise<readonly Grant[]> {
    return this.prisma.grant.findMany({
      where: { group: { members: { some: { userId } } } },
      select: { clusterId: true, namespace: true },
      distinct: ['clusterId', 'namespace'],
    });
  }

  /** Every grant of every group the API token is limited to (docs/adr/0026). */
  grantsForApiToken(tokenId: string): Promise<readonly Grant[]> {
    return this.prisma.grant.findMany({
      where: { group: { apiTokens: { some: { tokenId } } } },
      select: { clusterId: true, namespace: true },
      distinct: ['clusterId', 'namespace'],
    });
  }
}
