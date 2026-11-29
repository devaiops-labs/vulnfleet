import { describe, expect, it } from 'vitest';
import { sanitizeRequestUrl } from '../../src/common/logger.module.js';

describe('sanitizeRequestUrl', () => {
  it('redacts one-time OIDC credentials and keeps the rest', () => {
    expect(
      sanitizeRequestUrl('/api/v1/auth/oidc/callback?state=abc&code=xyz&iss=https%3A%2F%2Fsso'),
    ).toBe(
      '/api/v1/auth/oidc/callback?state=%5BREDACTED%5D&code=%5BREDACTED%5D&iss=https%3A%2F%2Fsso',
    );
    expect(sanitizeRequestUrl('/api/v1/findings?severity=HIGH')).toBe(
      '/api/v1/findings?severity=HIGH',
    );
    expect(sanitizeRequestUrl('/health/live')).toBe('/health/live');
  });
});
