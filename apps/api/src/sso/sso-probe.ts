import * as client from 'openid-client';
import type { SsoProviderType, SsoTestResultDto } from '@vulnfleet/shared';
import { AddressPolicy } from '../k8s/address-policy.js';

export interface SsoConnection {
  type: SsoProviderType;
  issuerUrl: string;
  clientId: string;
  clientSecret: string;
}

const DISCOVERY_TIMEOUT_SECONDS = 10;
/** An authorization code that cannot exist, to check the client credentials. */
const PROBE_CODE = 'vulnfleet-connection-test';
// Loopback is allowed: a development Keycloak (http://*.localhost) or a sidecar. Link-local
// and cloud metadata addresses are not: the issuer URL must not reach them.
const ISSUER_ADDRESSES = new AddressPolicy({ allowLoopback: true });

/** Why the issuer URL may not be contacted, or undefined. */
export function issuerHostProblem(issuerUrl: string): string | undefined {
  return ISSUER_ADDRESSES.checkHostname(new URL(issuerUrl).hostname);
}

/**
 * Reads the provider's discovery document (.well-known/openid-configuration). TLS
 * verification is never disabled; plain HTTP only reaches loopback hosts (the issuer
 * URL is validated before it gets here). A private CA goes in NODE_EXTRA_CA_CERTS.
 */
export async function discoverProvider(connection: SsoConnection): Promise<client.Configuration> {
  const problem = issuerHostProblem(connection.issuerUrl);
  if (problem) throw new Error(`Issuer address refused: ${problem}`);
  const url = new URL(connection.issuerUrl);
  return client.discovery(
    url,
    connection.clientId,
    undefined,
    client.ClientSecretBasic(connection.clientSecret),
    {
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- loopback-only, see above
      ...(url.protocol === 'http:' ? { execute: [client.allowInsecureRequests] } : {}),
      timeout: DISCOVERY_TIMEOUT_SECONDS,
    },
  );
}

/** A readable reason, never token or secret contents (library messages describe checks). */
export function describeError(error: unknown): string {
  if (!(error instanceof Error)) return 'Unknown error';
  const cause = error.cause;
  const code =
    cause && typeof cause === 'object' && 'code' in cause && typeof cause.code === 'string'
      ? cause.code
      : null;
  const causeMessage = cause instanceof Error ? cause.message : null;
  const detail = code ?? causeMessage;
  return detail && !error.message.includes(detail) ? `${error.message} (${detail})` : error.message;
}

/**
 * Tests a provider before it is enabled: discovery, then the client credentials. The
 * credentials are checked by redeeming an authorization code that does not exist: the
 * token endpoint authenticates the client first, so wrong credentials get 401
 * ("unauthorized_client" or "invalid_client" in Keycloak) and right ones get 400
 * "invalid_grant" for the code. Nothing is issued. (A client_credentials request does
 * not work: Keycloak answers 401 to it for a client without a service account, which is
 * the normal setup for Vulnfleet's client.)
 */
export async function probeProvider(
  connection: SsoConnection,
  redirectUri?: string,
): Promise<SsoTestResultDto> {
  const steps: SsoTestResultDto['steps'] = [];
  let config: client.Configuration;
  try {
    config = await discoverProvider(connection);
  } catch (error) {
    steps.push({
      name: 'discovery',
      status: 'error',
      message: `Could not read ${connection.issuerUrl}/.well-known/openid-configuration: ${describeError(error)}`,
    });
    return { ok: false, steps, provider: null };
  }

  const metadata = config.serverMetadata();
  const provider = {
    issuer: metadata.issuer,
    authorizationEndpoint: metadata.authorization_endpoint ?? '',
    endSessionEndpoint: metadata.end_session_endpoint ?? null,
    backchannelLogoutSupported: metadata.backchannel_logout_supported === true,
  };
  const realm = /\/realms\/[^/]+$/.test(new URL(metadata.issuer).pathname);
  if (!metadata.authorization_endpoint || !metadata.token_endpoint) {
    steps.push({
      name: 'discovery',
      status: 'error',
      message: 'The discovery document has no authorization or token endpoint.',
    });
    return { ok: false, steps, provider };
  }
  // Every supported type is Keycloak for now: its issuers end in /realms/<name>.
  steps.push(
    !realm
      ? {
          name: 'discovery',
          status: 'warning',
          message: `Found ${metadata.issuer}, which does not look like a Keycloak realm (…/realms/<name>).`,
        }
      : { name: 'discovery', status: 'ok', message: `Found ${metadata.issuer}.` },
  );

  try {
    await client.genericGrantRequest(config, 'authorization_code', {
      code: PROBE_CODE,
      ...(redirectUri ? { redirect_uri: redirectUri } : {}),
    });
    steps.push({
      name: 'client',
      status: 'warning',
      message: 'The provider accepted a made-up authorization code. Check its configuration.',
    });
  } catch (error) {
    if (error instanceof client.ResponseBodyError) {
      const rejected =
        error.status === 401 ||
        error.error === 'invalid_client' ||
        error.error === 'unauthorized_client';
      steps.push(
        rejected
          ? {
              name: 'client',
              status: 'error',
              message: `The provider rejected the client ID or secret (${error.error}).`,
            }
          : error.error === 'invalid_grant'
            ? { name: 'client', status: 'ok', message: 'Client ID and secret accepted.' }
            : {
                name: 'client',
                status: 'warning',
                message: `Unexpected answer from the token endpoint (${error.error}); the client ID and secret could not be confirmed.`,
              },
      );
    } else {
      steps.push({
        name: 'client',
        status: 'error',
        message: `Could not reach the token endpoint: ${describeError(error)}`,
      });
    }
  }
  return { ok: steps.every((step) => step.status !== 'error'), steps, provider };
}
