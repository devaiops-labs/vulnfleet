import { describe, expect, it } from 'vitest';
import { healthResponseSchema } from './health.js';
import { problemDetailsSchema } from './problem-details.js';

describe('healthResponseSchema', () => {
  it('accepts a valid payload', () => {
    const result = healthResponseSchema.safeParse({
      status: 'up',
      checks: { database: { status: 'up', durationMs: 3 } },
      version: '0.0.0',
      timestamp: new Date().toISOString(),
    });
    expect(result.success).toBe(true);
  });

  it('rejects an unknown status', () => {
    const result = healthResponseSchema.safeParse({
      status: 'degraded',
      checks: {},
      version: '0.0.0',
      timestamp: new Date().toISOString(),
    });
    expect(result.success).toBe(false);
  });
});

describe('problemDetailsSchema', () => {
  it('accepts extension members', () => {
    const result = problemDetailsSchema.safeParse({
      type: 'about:blank',
      title: 'Not Found',
      status: 404,
      traceId: 'abc',
    });
    expect(result.success).toBe(true);
  });
});
