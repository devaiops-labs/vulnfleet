export type ClusterErrorKind =
  'http' | 'timeout' | 'network' | 'tls' | 'dns' | 'blocked' | 'too_large' | 'invalid_response';

const MAX_MESSAGE_LENGTH = 500;

/** Removes control characters and caps the length of text that came from a cluster. */
export function sanitizeRemoteText(text: string): string {
  // eslint-disable-next-line no-control-regex -- stripping control characters is the point
  const clean = text.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  return clean.length > MAX_MESSAGE_LENGTH ? `${clean.slice(0, MAX_MESSAGE_LENGTH)}…` : clean;
}

/**
 * Error talking to a cluster API server. The message is safe to store and show to
 * admins: it never contains the token, request headers, or response bodies other
 * than the Kubernetes Status message.
 */
export class ClusterApiError extends Error {
  constructor(
    public readonly kind: ClusterErrorKind,
    message: string,
    public readonly status?: number,
  ) {
    super(sanitizeRemoteText(message));
    this.name = 'ClusterApiError';
  }

  /** Transient failures worth retrying with backoff. */
  get retryable(): boolean {
    if (this.kind === 'timeout' || this.kind === 'network') return true;
    if (this.kind === 'http' && this.status !== undefined) {
      return this.status === 429 || this.status >= 500;
    }
    return false;
  }
}

const TLS_ERROR_CODES = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'CERT_SIGNATURE_FAILURE',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'ERR_SSL_WRONG_VERSION_NUMBER',
]);

const NETWORK_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EPIPE',
  'UND_ERR_SOCKET',
  'UND_ERR_CLOSED',
]);

const TIMEOUT_ERROR_CODES = new Set([
  'ETIMEDOUT',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'ABORT_ERR',
]);

function errorCode(error: unknown): string | undefined {
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current instanceof Error; depth += 1) {
    const code = (current as Error & { code?: unknown }).code;
    if (typeof code === 'string') return code;
    current = current.cause;
  }
  return undefined;
}

/** Maps low-level errors (undici, TLS, DNS) to a ClusterApiError with a safe message. */
export function toClusterApiError(error: unknown): ClusterApiError {
  if (error instanceof ClusterApiError) return error;
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current instanceof Error; depth += 1) {
    if (current instanceof ClusterApiError) return current;
    current = current.cause;
  }
  const code = errorCode(error);
  if (code && TLS_ERROR_CODES.has(code)) {
    return new ClusterApiError('tls', `TLS verification failed (${code})`);
  }
  if (code && (code.startsWith('ERR_SSL') || code.startsWith('ERR_TLS'))) {
    return new ClusterApiError('tls', `TLS error (${code})`);
  }
  if (code && TIMEOUT_ERROR_CODES.has(code)) {
    return new ClusterApiError('timeout', `Request timed out (${code})`);
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return new ClusterApiError('dns', `DNS lookup failed (${code})`);
  }
  if (code && NETWORK_ERROR_CODES.has(code)) {
    return new ClusterApiError('network', `Connection failed (${code})`);
  }
  if (error instanceof Error && error.name === 'TimeoutError') {
    return new ClusterApiError('timeout', 'Request timed out');
  }
  return new ClusterApiError('network', `Request failed${code ? ` (${code})` : ''}`);
}
