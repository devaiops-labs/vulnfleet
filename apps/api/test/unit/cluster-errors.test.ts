import { describe, expect, it } from 'vitest';
import { ClusterApiError, sanitizeRemoteText, toClusterApiError } from '../../src/k8s/errors.js';

const withCode = (code: string) => Object.assign(new Error('boom'), { code });

describe('toClusterApiError', () => {
  it.each([
    ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'tls'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', 'tls'],
    ['UND_ERR_HEADERS_TIMEOUT', 'timeout'],
    ['ECONNREFUSED', 'network'],
    ['ENOTFOUND', 'dns'],
  ])('maps %s to %s', (code, kind) => {
    expect(toClusterApiError(withCode(code)).kind).toBe(kind);
  });

  it('reads codes from causes', () => {
    const error = new TypeError('fetch failed', { cause: withCode('ECONNRESET') });
    expect(toClusterApiError(error).kind).toBe('network');
  });

  it('retries only transient failures', () => {
    expect(new ClusterApiError('http', 'x', 503).retryable).toBe(true);
    expect(new ClusterApiError('http', 'x', 429).retryable).toBe(true);
    expect(new ClusterApiError('http', 'x', 401).retryable).toBe(false);
    expect(new ClusterApiError('http', 'x', 403).retryable).toBe(false);
    expect(new ClusterApiError('tls', 'x').retryable).toBe(false);
    expect(new ClusterApiError('timeout', 'x').retryable).toBe(true);
  });

  it('sanitizes remote text', () => {
    expect(sanitizeRemoteText('a\u0000b\nc')).toBe('a b c');
    expect(sanitizeRemoteText('x'.repeat(600))).toHaveLength(501);
  });
});
