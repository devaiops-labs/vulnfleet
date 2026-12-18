import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { loadTls } from './fixtures.js';

type Resource =
  | 'vulnerabilityreports'
  | 'clustervulnerabilityreports'
  | 'sbomreports'
  | 'clustersbomreports'
  | 'exposedsecretreports'
  | 'configauditreports'
  | 'clusterconfigauditreports';

export interface FakeRequest {
  resource: string;
  limit: number | undefined;
  continueToken: string | undefined;
  authorization: string | undefined;
}

export interface FakeResponseOverride {
  status: number;
  body?: unknown;
  /** Delay before answering, to trigger client timeouts. */
  delayMs?: number;
}

/**
 * Minimal HTTPS Kubernetes API for the Trivy CRDs: bearer auth, limit/continue
 * pagination, and programmable failures. Uses the test CA in fixtures/tls.
 */
export class FakeKubeApi {
  readonly items: Record<Resource, unknown[]> = {
    vulnerabilityreports: [],
    clustervulnerabilityreports: [],
    sbomreports: [],
    clustersbomreports: [],
    exposedsecretreports: [],
    configauditreports: [],
    clusterconfigauditreports: [],
  };
  readonly requests: FakeRequest[] = [];
  /** Answers for the next requests, consumed in order (any resource). */
  readonly queue: FakeResponseOverride[] = [];
  /** Fails every request with this answer while set. */
  always: FakeResponseOverride | undefined;
  /** When set, requests carrying a continue token fail with it (once per entry). */
  continueFailures: FakeResponseOverride[] = [];
  clusterCrdInstalled = true;
  namespacedCrdInstalled = true;
  /** SBOM CRDs: installed (404 otherwise) and allowed by RBAC (403 otherwise). */
  sbomCrdInstalled = true;
  sbomForbidden = false;
  /** Fails SBOM requests only, with this answer, while set. */
  sbomAlways: FakeResponseOverride | undefined;
  /** Exposed secret CRD: installed (404 otherwise) and allowed by RBAC (403 otherwise). */
  secretCrdInstalled = true;
  secretForbidden = false;
  /** Fails exposed secret requests only, with this answer, while set. */
  secretAlways: FakeResponseOverride | undefined;
  /** Config audit CRDs: installed (404 otherwise) and allowed by RBAC (403 otherwise). */
  configAuditCrdInstalled = true;
  clusterConfigAuditCrdInstalled = true;
  configAuditForbidden = false;
  /** Fails config audit requests only, with this answer, while set. */
  configAuditAlways: FakeResponseOverride | undefined;
  token: string;
  private server: Server | undefined;

  constructor(token: string) {
    this.token = token;
  }

  get url(): string {
    const address = this.server?.address() as AddressInfo | null;
    if (!address) throw new Error('Fake API is not listening');
    return `https://127.0.0.1:${address.port}`;
  }

  async start(): Promise<void> {
    this.server = createServer(
      { cert: loadTls('server.crt'), key: loadTls('server.key') },
      (request, response) => {
        void this.handle(request.url ?? '/', request.headers.authorization).then(
          ({ status, body, delayMs }) => {
            const send = () => {
              response.writeHead(status, { 'content-type': 'application/json' });
              response.end(JSON.stringify(body ?? {}));
            };
            if (delayMs) setTimeout(send, delayMs);
            else send();
          },
        );
      },
    );
    await new Promise<void>((resolve) => this.server?.listen(0, '127.0.0.1', resolve));
  }

  async stop(): Promise<void> {
    this.server?.closeAllConnections();
    await new Promise<void>((resolve) => {
      if (this.server) {
        this.server.close(() => {
          resolve();
        });
      } else {
        resolve();
      }
    });
  }

  reset(): void {
    this.items.vulnerabilityreports = [];
    this.items.clustervulnerabilityreports = [];
    this.items.sbomreports = [];
    this.items.clustersbomreports = [];
    this.items.exposedsecretreports = [];
    this.items.configauditreports = [];
    this.items.clusterconfigauditreports = [];
    this.requests.length = 0;
    this.queue.length = 0;
    this.always = undefined;
    this.continueFailures = [];
    this.clusterCrdInstalled = true;
    this.namespacedCrdInstalled = true;
    this.sbomCrdInstalled = true;
    this.sbomForbidden = false;
    this.sbomAlways = undefined;
    this.secretCrdInstalled = true;
    this.secretForbidden = false;
    this.secretAlways = undefined;
    this.configAuditCrdInstalled = true;
    this.clusterConfigAuditCrdInstalled = true;
    this.configAuditForbidden = false;
    this.configAuditAlways = undefined;
  }

  private handle(
    rawUrl: string,
    authorization: string | undefined,
  ): Promise<{ status: number; body?: unknown; delayMs?: number }> {
    const url = new URL(rawUrl, 'https://fake');
    const match = /^\/apis\/aquasecurity\.github\.io\/v1alpha1\/([a-z]+)$/.exec(url.pathname);
    const limitParam = url.searchParams.get('limit');
    const continueToken = url.searchParams.get('continue') ?? undefined;
    this.requests.push({
      resource: match?.[1] ?? url.pathname,
      limit: limitParam ? Number(limitParam) : undefined,
      continueToken,
      authorization,
    });
    if (this.always) return Promise.resolve(this.always);
    const queued = this.queue.shift();
    if (queued) return Promise.resolve(queued);
    if (authorization !== `Bearer ${this.token}`)
      return Promise.resolve(status(401, 'Unauthorized'));
    if (continueToken) {
      const failure = this.continueFailures.shift();
      if (failure) return Promise.resolve(failure);
    }
    const resource = match?.[1] as Resource | undefined;
    if (!resource || !(resource in this.items)) return Promise.resolve(status(404, 'Not Found'));
    if (resource.includes('sbom')) {
      if (this.sbomAlways) return Promise.resolve(this.sbomAlways);
      if (this.sbomForbidden) {
        return Promise.resolve(
          status(403, `${resource}.aquasecurity.github.io is forbidden: cannot list resource`),
        );
      }
      if (!this.sbomCrdInstalled) {
        return Promise.resolve(status(404, 'the server could not find the requested resource'));
      }
    }
    if (resource === 'exposedsecretreports') {
      if (this.secretAlways) return Promise.resolve(this.secretAlways);
      if (this.secretForbidden) {
        return Promise.resolve(
          status(403, `.aquasecurity.github.io is forbidden: cannot list resource`),
        );
      }
      if (!this.secretCrdInstalled) {
        return Promise.resolve(status(404, 'the server could not find the requested resource'));
      }
    }
    if (resource.includes('configaudit')) {
      if (this.configAuditAlways) return Promise.resolve(this.configAuditAlways);
      if (this.configAuditForbidden) {
        return Promise.resolve(
          status(403, `${resource}.aquasecurity.github.io is forbidden: cannot list resource`),
        );
      }
      const installed =
        resource === 'configauditreports'
          ? this.configAuditCrdInstalled
          : this.clusterConfigAuditCrdInstalled;
      if (!installed) {
        return Promise.resolve(status(404, 'the server could not find the requested resource'));
      }
    }
    if (resource === 'clustervulnerabilityreports' && !this.clusterCrdInstalled) {
      return Promise.resolve(status(404, 'the server could not find the requested resource'));
    }
    if (resource === 'vulnerabilityreports' && !this.namespacedCrdInstalled) {
      return Promise.resolve(status(404, 'the server could not find the requested resource'));
    }
    const all = this.items[resource];
    const offset = continueToken ? Number(Buffer.from(continueToken, 'base64url').toString()) : 0;
    const limit = limitParam ? Number(limitParam) : all.length;
    const page = all.slice(offset, offset + limit);
    const next =
      offset + limit < all.length
        ? Buffer.from(String(offset + limit)).toString('base64url')
        : undefined;
    return Promise.resolve({
      status: 200,
      body: {
        apiVersion: 'aquasecurity.github.io/v1alpha1',
        kind: 'List',
        metadata: { resourceVersion: '5000', ...(next ? { continue: next } : {}) },
        items: page,
      },
    });
  }
}

export function status(code: number, message: string): FakeResponseOverride {
  return {
    status: code,
    body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', message, code },
  };
}
