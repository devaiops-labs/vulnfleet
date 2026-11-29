import { Inject, Injectable } from '@nestjs/common';
import type { OidcLoginFlow } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

@Injectable()
export class OidcFlowsRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async create(flow: Omit<OidcLoginFlow, 'createdAt'>): Promise<void> {
    await this.prisma.oidcLoginFlow.create({ data: flow });
  }

  /** Reads and deletes a flow in one statement: each flow can be completed once. */
  async take(id: string): Promise<OidcLoginFlow | null> {
    const rows = await this.prisma.$queryRaw<OidcLoginFlow[]>`
      DELETE FROM oidc_login_flows WHERE id = ${id} RETURNING *`;
    return rows[0] ?? null;
  }
}
