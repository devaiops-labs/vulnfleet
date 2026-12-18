import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import type { LookupFunction } from 'node:net';
import {
  ApiException,
  createConfiguration,
  CustomObjectsApi,
  ResponseContext,
  ServerConfiguration,
  wrapHttpLibrary,
  type RequestContext,
} from '@kubernetes/client-node';
import { Agent, request } from 'undici';
import type { AddressPolicy } from './address-policy.js';
import { ClusterApiError, toClusterApiError } from './errors.js';

export const TRIVY_GROUP = 'aquasecurity.github.io';
export const TRIVY_VERSION = 'v1alpha1';
export type TrivyResource =
  | 'vulnerabilityreports'
  | 'clustervulnerabilityreports'
  | 'sbomreports'
  | 'clustersbomreports'
  | 'exposedsecretreports'
  | 'configauditreports'
  | 'clusterconfigauditreports';

export interface ClusterConnection {
  apiUrl: string;
  caCertPem: string;
  token: string;
}

export interface ClusterClientOptions {
  timeoutMs: number;
  maxResponseBytes: number;
  maxRetries: number;
  retryBaseDelayMs: number;
  addressPolicy: AddressPolicy;
  /** Injected for tests. */
  sleep?: (ms: number) => Promise<void>;
}

export interface ListPage {
  items: unknown[];
  continueToken: string | undefined;
}

const defaultSleep = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

/** DNS lookup that refuses any hostname resolving to a disallowed address. */
function createGuardedLookup(policy: AddressPolicy): LookupFunction {
  return (hostname, options, callback) => {
    dnsLookup(hostname, { ...options, all: true }, (error, addresses: LookupAddress[]) => {
      if (error) {
        callback(error, '', 0);
        return;
      }
      for (const address of addresses) {
        const reason = policy.checkAddress(address.address);
        if (reason) {
          callback(
            new ClusterApiError('blocked', `Host resolves to a blocked address: ${reason}`),
            '',
            0,
          );
          return;
        }
      }
      const first = addresses[0];
      if (!first) {
        callback(new ClusterApiError('dns', 'DNS lookup returned no addresses'), '', 0);
        return;
      }
      if ((options as { all?: boolean }).all) {
        (callback as unknown as (e: null, a: LookupAddress[]) => void)(null, addresses);
      } else {
        callback(null, first.address, first.family);
      }
    });
  };
}

function statusMessage(body: unknown): string | undefined {
  let parsed: unknown = body;
  if (typeof body === 'string') {
    try {
      parsed = JSON.parse(body);
    } catch {
      return undefined;
    }
  }
  if (parsed && typeof parsed === 'object' && 'message' in parsed) {
    const { message } = parsed;
    return typeof message === 'string' ? message : undefined;
  }
  return undefined;
}

/**
 * Minimal read-only client for the Trivy Operator CRDs. Uses @kubernetes/client-node
 * for request building and an undici transport we control: one connection pool per
 * client, the cluster CA only (TLS verification is never disabled), connect-time DNS
 * checks against the address policy, timeouts, and a response size cap.
 */
export class ClusterClient {
  private readonly dispatcher: Agent;
  private readonly api: CustomObjectsApi;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(
    connection: ClusterConnection,
    private readonly options: ClusterClientOptions,
  ) {
    const urlProblem = options.addressPolicy.checkUrl(connection.apiUrl);
    if (urlProblem) throw new ClusterApiError('blocked', `Cluster API URL ${urlProblem}`);
    this.sleep = options.sleep ?? defaultSleep;
    this.dispatcher = new Agent({
      connect: {
        ca: connection.caCertPem,
        rejectUnauthorized: true,
        timeout: options.timeoutMs,
        lookup: createGuardedLookup(options.addressPolicy),
      },
      headersTimeout: options.timeoutMs,
      bodyTimeout: options.timeoutMs,
      connections: 4,
    });

    const authorization = `Bearer ${connection.token}`;
    const { dispatcher } = this;
    const { maxResponseBytes, timeoutMs } = options;
    const httpApi = wrapHttpLibrary({
      async send(context: RequestContext): Promise<ResponseContext> {
        const response = await request(context.getUrl(), {
          method: context.getHttpMethod() as 'GET',
          headers: {
            ...context.getHeaders(),
            accept: 'application/json',
            authorization,
          },
          dispatcher,
          signal: AbortSignal.timeout(timeoutMs),
        });
        const declared = Number(response.headers['content-length'] ?? '0');
        if (declared > maxResponseBytes) {
          response.body.destroy();
          throw new ClusterApiError('too_large', `Response exceeds ${maxResponseBytes} bytes`);
        }
        const chunks: Buffer[] = [];
        let size = 0;
        for await (const chunk of response.body) {
          const buffer = chunk as Buffer;
          size += buffer.length;
          if (size > maxResponseBytes) {
            response.body.destroy();
            throw new ClusterApiError('too_large', `Response exceeds ${maxResponseBytes} bytes`);
          }
          chunks.push(buffer);
        }
        const payload = Buffer.concat(chunks);
        const headers: Record<string, string> = {};
        for (const [name, value] of Object.entries(response.headers)) {
          if (typeof value === 'string') headers[name] = value;
        }
        return new ResponseContext(response.statusCode, headers, {
          text: () => Promise.resolve(payload.toString('utf8')),
          binary: () => Promise.resolve(payload),
          stream: () => null,
        });
      },
    });

    this.api = new CustomObjectsApi(
      createConfiguration({
        baseServer: new ServerConfiguration(connection.apiUrl.replace(/\/+$/, ''), {}),
        httpApi,
        authMethods: {},
      }),
    );
  }

  /** Lists one page of a Trivy report resource across all namespaces. */
  async listPage(
    resource: TrivyResource,
    limit: number,
    continueToken?: string,
  ): Promise<ListPage> {
    return this.withRetries(async () => {
      let result: unknown;
      try {
        result = await this.api.listClusterCustomObject({
          group: TRIVY_GROUP,
          version: TRIVY_VERSION,
          plural: resource,
          limit,
          ...(continueToken ? { _continue: continueToken } : {}),
        });
      } catch (error) {
        if (error instanceof ApiException) {
          const status = (error as ApiException<unknown>).code;
          const detail = statusMessage((error as ApiException<unknown>).body);
          throw new ClusterApiError(
            'http',
            `Kubernetes API returned HTTP ${status}${detail ? `: ${detail}` : ''}`,
            status,
          );
        }
        throw toClusterApiError(error);
      }
      if (
        !result ||
        typeof result !== 'object' ||
        !Array.isArray((result as { items?: unknown }).items)
      ) {
        throw new ClusterApiError('invalid_response', 'List response has no items array');
      }
      const list = result as { items: unknown[]; metadata?: { continue?: unknown } };
      const next = list.metadata?.continue;
      return {
        items: list.items,
        continueToken: typeof next === 'string' && next.length > 0 ? next : undefined,
      };
    });
  }

  private async withRetries<T>(operation: () => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt += 1) {
      try {
        return await operation();
      } catch (error) {
        const clusterError = toClusterApiError(error);
        if (!clusterError.retryable || attempt >= this.options.maxRetries) throw clusterError;
        const delay = this.options.retryBaseDelayMs * 2 ** attempt * (0.5 + Math.random() * 0.5);
        await this.sleep(Math.round(delay));
      }
    }
  }

  async close(): Promise<void> {
    await this.dispatcher.close();
  }
}
