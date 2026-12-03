import { describe, expect, it } from 'vitest';
import { InvalidConfigurationError, loadEnv } from '../../src/config/env.js';

const KEY = Buffer.alloc(32, 7).toString('base64');
const base = {
  DATABASE_URL: 'postgresql://user:secret-password@localhost:5432/vulnfleet',
  TOKEN_ENCRYPTION_KEYS: `v1:${KEY}`,
  TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION: 'v1',
};

describe('loadEnv', () => {
  it('applies defaults', () => {
    const env = loadEnv(base);
    expect(env.NODE_ENV).toBe('development');
    expect(env.API_PORT).toBe(3000);
    expect(env.AUTH_MODE).toBe('session');
    expect(env.LOCAL_LOGIN_ENABLED).toBe(true);
    expect(env.OIDC_ENABLED).toBe(false);
    expect(env.SESSION_COOKIE_SECURE).toBe(true);
    expect(env.API_DOCS_ENABLED).toBe(true);
  });

  it('requires DATABASE_URL', () => {
    expect(() => loadEnv({})).toThrow(InvalidConfigurationError);
  });

  it('rejects a non-PostgreSQL DATABASE_URL', () => {
    expect(() => loadEnv({ ...base, DATABASE_URL: 'mysql://localhost/db' })).toThrow(
      /DATABASE_URL/,
    );
  });

  it('refuses AUTH_MODE=dev when NODE_ENV=production', () => {
    expect(() => loadEnv({ ...base, NODE_ENV: 'production', AUTH_MODE: 'dev' })).toThrow(
      /AUTH_MODE=dev is not allowed when NODE_ENV=production/,
    );
  });

  it('allows AUTH_MODE=dev outside production', () => {
    expect(loadEnv({ ...base, NODE_ENV: 'development', AUTH_MODE: 'dev' }).AUTH_MODE).toBe('dev');
  });

  it('never echoes values in error messages', () => {
    try {
      loadEnv({ ...base, DATABASE_URL: 'mysql://user:secret-password@localhost/db' });
      expect.unreachable();
    } catch (error) {
      expect(String(error)).not.toContain('secret-password');
    }
  });

  it('parses booleans strictly', () => {
    expect(loadEnv({ ...base, API_DOCS_ENABLED: 'false' }).API_DOCS_ENABLED).toBe(false);
    expect(() => loadEnv({ ...base, API_DOCS_ENABLED: 'no' })).toThrow(/API_DOCS_ENABLED/);
  });

  it('parses versioned encryption keys', () => {
    const second = Buffer.alloc(32, 9).toString('base64');
    const env = loadEnv({
      ...base,
      TOKEN_ENCRYPTION_KEYS: `v1:${KEY},v2:${second}`,
      TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION: 'v2',
    });
    expect([...env.TOKEN_ENCRYPTION_KEYS.keys()]).toEqual(['v1', 'v2']);
  });

  it('rejects keys that are not 32 bytes, without echoing them', () => {
    const short = Buffer.alloc(16, 1).toString('base64');
    try {
      loadEnv({ ...base, TOKEN_ENCRYPTION_KEYS: `v1:${short}` });
      expect.unreachable();
    } catch (error) {
      expect(String(error)).toMatch(/TOKEN_ENCRYPTION_KEYS/);
      expect(String(error)).not.toContain(short);
    }
  });

  it('reports a missing or empty key list as a configuration error', () => {
    expect(() => loadEnv({ ...base, TOKEN_ENCRYPTION_KEYS: '' })).toThrow(
      InvalidConfigurationError,
    );
    const withoutKeys: Record<string, string> = { ...base };
    delete withoutKeys.TOKEN_ENCRYPTION_KEYS;
    expect(() => loadEnv(withoutKeys)).toThrow(/TOKEN_ENCRYPTION_KEYS/);
  });

  it('requires the active key version to exist', () => {
    expect(() => loadEnv({ ...base, TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION: 'v9' })).toThrow(
      /TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION/,
    );
  });

  it('refuses CLUSTER_URL_ALLOW_LOOPBACK in production', () => {
    expect(() =>
      loadEnv({ ...base, NODE_ENV: 'production', CLUSTER_URL_ALLOW_LOOPBACK: 'true' }),
    ).toThrow(/CLUSTER_URL_ALLOW_LOOPBACK=true is not allowed/);
  });

  describe('authentication settings', () => {
    const oidc = {
      ...base,
      OIDC_ENABLED: 'true',
      PUBLIC_URL: 'https://vulnfleet.example.com/',
      OIDC_ISSUER_URL: 'https://sso.example.com/realms/main',
      OIDC_CLIENT_ID: 'vulnfleet',
      OIDC_CLIENT_SECRET: 'client-secret-value',
    };

    it('accepts a complete OIDC configuration and normalizes PUBLIC_URL to an origin', () => {
      const env = loadEnv(oidc);
      expect(env.PUBLIC_URL).toBe('https://vulnfleet.example.com');
      expect(env.OIDC_SCOPES).toBe('openid profile email');
    });

    it('requires issuer, client id and secret when OIDC is enabled, without echoing them', () => {
      try {
        loadEnv({ ...oidc, OIDC_CLIENT_ID: undefined, OIDC_ISSUER_URL: undefined });
        expect.unreachable();
      } catch (error) {
        expect(String(error)).toMatch(/OIDC_CLIENT_ID: Required/);
        expect(String(error)).toMatch(/OIDC_ISSUER_URL: Required/);
        expect(String(error)).not.toContain('client-secret-value');
      }
    });

    it('accepts plain-HTTP issuers only on localhost', () => {
      expect(
        loadEnv({ ...oidc, OIDC_ISSUER_URL: 'http://keycloak.localhost:8180/realms/x' })
          .OIDC_ENABLED,
      ).toBe(true);
      expect(() =>
        loadEnv({ ...oidc, OIDC_ISSUER_URL: 'http://sso.example.com/realms/x' }),
      ).toThrow(/OIDC_ISSUER_URL: Must use https/);
    });

    it('requires PUBLIC_URL with OIDC and in production', () => {
      expect(() => loadEnv({ ...oidc, PUBLIC_URL: undefined })).toThrow(/PUBLIC_URL/);
      expect(() => loadEnv({ ...base, NODE_ENV: 'production' })).toThrow(/PUBLIC_URL/);
    });

    it('refuses insecure cookies in production', () => {
      expect(() =>
        loadEnv({
          ...base,
          NODE_ENV: 'production',
          PUBLIC_URL: 'https://v.example.com',
          SESSION_COOKIE_SECURE: 'false',
        }),
      ).toThrow(/SESSION_COOKIE_SECURE=false is not allowed/);
    });

    it('accepts LOCAL_LOGIN_ENABLED=false alone: local accounts work until SSO is enabled', () => {
      expect(loadEnv({ ...base, LOCAL_LOGIN_ENABLED: 'false' }).LOCAL_LOGIN_ENABLED).toBe(false);
    });

    it('keeps BOOTSTRAP_ADMIN_SUBS only to warn that it is ignored', () => {
      expect(loadEnv({ ...base, BOOTSTRAP_ADMIN_SUBS: ' a-1 ' }).BOOTSTRAP_ADMIN_SUBS).toBe('a-1');
      expect(loadEnv({ ...base, BOOTSTRAP_ADMIN_SUBS: ' ' }).BOOTSTRAP_ADMIN_SUBS).toBeUndefined();
    });
  });
});
