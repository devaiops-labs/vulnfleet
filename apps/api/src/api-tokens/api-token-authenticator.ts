import { Inject, Injectable } from '@nestjs/common';
import type { Request } from 'express';
import { API_TOKEN_PREFIX } from '@vulnfleet/shared';
import type { Principal } from '../auth/principal.js';
import { hashToken } from '../auth/tokens.js';
import { ApiTokensRepository } from './api-tokens.repository.js';

/** lastUsedAt is written at most this often per token. */
const TOUCH_INTERVAL_MS = 60_000;
const TOKEN_PATTERN = new RegExp(`^${API_TOKEN_PREFIX}[A-Za-z0-9_-]{43}$`);

/**
 * The API token of a request, or null when it carries none. Other Authorization headers
 * (a proxy's Basic credentials, for example) are not ours: the session cookie decides.
 */
export function readApiToken(request: Pick<Request, 'header'>): string | null {
  const match = /^Bearer +(\S+)$/i.exec(request.header('authorization')?.trim() ?? '');
  return match?.[1]?.startsWith(API_TOKEN_PREFIX) ? match[1] : null;
}

/** Turns an API token into a read-only principal (docs/adr/0026). */
@Injectable()
export class ApiTokenAuthenticator {
  constructor(@Inject(ApiTokensRepository) private readonly tokens: ApiTokensRepository) {}

  /** Read on every request, no cache: a deleted token stops working at once. */
  async authenticate(token: string, now = new Date()): Promise<Principal | null> {
    if (!TOKEN_PATTERN.test(token)) return null;
    const row = await this.tokens.findByHash(hashToken(token));
    if (!row || row.expiresAt.getTime() <= now.getTime()) return null;
    if (!row.lastUsedAt || now.getTime() - row.lastUsedAt.getTime() > TOUCH_INTERVAL_MS) {
      await this.tokens.touch(row.id, now);
    }
    return {
      userId: null,
      label: `token:${row.name}`,
      isPlatformAdmin: false,
      provider: 'token',
      apiToken: { id: row.id, allClusters: row.allClusters },
    };
  }
}
