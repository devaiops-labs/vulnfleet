import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from 'jose';

/**
 * Minimal OpenID provider for integration tests: discovery, JWKS, token endpoint with
 * PKCE checks (client authenticated first, like Keycloak), end-session
 * endpoint, and signed logout tokens. Issuer on localhost.
 */
export interface FakeOidc {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Approves an authorization request and returns the code the browser would carry back. */
  approve(
    authorizeUrl: string,
    user: { sub: string; preferred_username?: string; name?: string; email?: string },
    overrides?: { nonce?: string },
  ): { code: string; state: string; sid: string };
  /** Signed with the provider key, or with an unknown key when `forged`. */
  logoutToken(claims: Record<string, unknown>, forged?: boolean): Promise<string>;
  close(): Promise<void>;
}

interface PendingCode {
  challenge: string;
  nonce: string;
  redirectUri: string;
  sub: string;
  sid: string;
  profile: Record<string, string>;
}

export async function startFakeOidc(): Promise<FakeOidc> {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid: 'test-key', alg: 'RS256', use: 'sig' };
  const clientId = 'vulnfleet';
  const clientSecret = randomBytes(16).toString('hex');
  const codes = new Map<string, PendingCode>();
  let issuer = '';

  const sign = (claims: Record<string, unknown>, key: CryptoKey = privateKey) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(issuer)
      .setAudience(clientId)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(key);

  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', issuer);
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === '/.well-known/openid-configuration') {
      json(200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        end_session_endpoint: `${issuer}/logout`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['client_secret_basic'],
      });
      return;
    }
    if (url.pathname === '/jwks') {
      json(200, { keys: [jwk] });
      return;
    }
    if (url.pathname === '/token' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk: Buffer) => (body += chunk.toString()));
      req.on('end', () => {
        const form = new URLSearchParams(body);
        const auth = Buffer.from(
          (req.headers.authorization ?? '').replace(/^Basic /, ''),
          'base64',
        ).toString();
        const [id, secret] = auth.split(':').map(decodeURIComponent);
        // Like Keycloak: the client is authenticated first (401 when that fails), then
        // the code is checked (400 "invalid_grant").
        if (id !== clientId || secret !== clientSecret) {
          json(401, {
            error: 'unauthorized_client',
            error_description: 'Invalid client or Invalid client credentials',
          });
          return;
        }
        const pending = codes.get(form.get('code') ?? '');
        codes.delete(form.get('code') ?? '');
        const verifier = form.get('code_verifier') ?? '';
        const challenge = createHash('sha256').update(verifier).digest('base64url');
        if (
          !pending ||
          pending.challenge !== challenge ||
          pending.redirectUri !== form.get('redirect_uri')
        ) {
          json(400, { error: 'invalid_grant' });
          return;
        }
        void sign({
          sub: pending.sub,
          nonce: pending.nonce,
          sid: pending.sid,
          ...pending.profile,
        }).then((idToken) => {
          json(200, {
            access_token: randomBytes(16).toString('hex'),
            token_type: 'Bearer',
            expires_in: 300,
            id_token: idToken,
          });
        });
      });
      return;
    }
    json(404, { error: 'not_found' });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  issuer = `http://localhost:${String((server.address() as AddressInfo).port)}`;

  return {
    issuer,
    clientId,
    clientSecret,
    approve(authorizeUrl, user, overrides = {}) {
      const url = new URL(authorizeUrl);
      const code = randomBytes(16).toString('hex');
      const sid = randomUUID();
      const profile: Record<string, string> = {};
      for (const key of ['preferred_username', 'name', 'email'] as const) {
        const value = user[key];
        if (value) profile[key] = value;
      }
      codes.set(code, {
        challenge: url.searchParams.get('code_challenge') ?? '',
        nonce: overrides.nonce ?? url.searchParams.get('nonce') ?? '',
        redirectUri: url.searchParams.get('redirect_uri') ?? '',
        sub: user.sub,
        sid,
        profile,
      });
      return { code, state: url.searchParams.get('state') ?? '', sid };
    },
    logoutToken: async (claims, forged = false) =>
      sign(
        { jti: randomUUID(), ...claims },
        forged ? (await generateKeyPair('RS256')).privateKey : privateKey,
      ),
    close: () =>
      new Promise((resolve) =>
        server.close(() => {
          resolve();
        }),
      ),
  };
}
