import { expect, test } from '@playwright/test';

test.describe('web security (nginx in front of the api)', () => {
  test('never serves Prometheus metrics through the web origin', async ({ request }) => {
    for (const path of ['/metrics', '/api/metrics', '/api/v1/metrics', '/health/../metrics']) {
      const res = await request.get(path);
      expect(res.status(), path).toBe(404);
      expect(await res.text(), path).not.toContain('vulnfleet_http_requests_total');
    }
  });

  test('sends the security headers on the app and keeps the CSP strict', async ({ request }) => {
    const res = await request.get('/login');
    const headers = res.headers();
    expect(headers['content-security-policy']).toContain("default-src 'self'");
    expect(headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(headers['content-security-policy']).not.toContain('unsafe-inline');
    expect(headers['content-security-policy']).not.toContain('unsafe-eval');
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['referrer-policy']).toBe('no-referrer');
    expect(headers['server']).toBe('nginx');
  });
});
