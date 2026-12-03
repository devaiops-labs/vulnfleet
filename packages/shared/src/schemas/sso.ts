import { z } from 'zod';

/**
 * Single sign-on (docs/adr/0017). Configured by platform admins in System > Settings >
 * Single sign on. One provider at a time; `type` leaves room for other kinds later.
 */
export const SSO_PROVIDER_TYPES = [
  {
    type: 'keycloak-oidc',
    label: 'Keycloak (OpenID Connect)',
    description:
      'Authorization code flow with PKCE through a confidential Keycloak client. ' +
      'Back-channel and single logout supported.',
  },
] as const;

export const ssoProviderTypeSchema = z.enum(['keycloak-oidc']);
export type SsoProviderType = z.infer<typeof ssoProviderTypeSchema>;

export const SSO_DEFAULT_SCOPES = 'openid profile email';
export const SSO_DEFAULT_BUTTON_LABEL = 'Sign in with Keycloak';
export const SSO_BUTTON_LABEL_MAX = 64;

/**
 * https everywhere; plain http only for hosts that cannot leave the machine. No
 * credentials, query, or fragment. (A pattern, not URL: this package has no DOM or Node
 * types; the api parses the URL again before using it.)
 */
export function isAllowedIssuerUrl(value: string): boolean {
  const match = /^(https?):\/\/([^/?#@\s]+)(\/[^?#\s]*)?$/i.exec(value);
  if (!match?.[1] || !match[2]) return false;
  if (match[1].toLowerCase() === 'https') return true;
  const host = match[2].toLowerCase().replace(/:\d+$/, '');
  return host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1';
}

const issuerUrlSchema = z
  .url()
  .trim()
  .max(2048)
  .refine(isAllowedIssuerUrl, {
    error: 'Must be an https URL without credentials, query or fragment (http only for localhost)',
  })
  // The issuer is compared exactly with the "iss" claim: no trailing slash.
  .transform((value) => value.replace(/\/+$/, ''));

const scopesSchema = z
  .string()
  .trim()
  .max(512)
  .regex(/^[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*$/, 'Space-separated scopes')
  .refine((value) => value.split(' ').includes('openid'), 'Must include "openid"');

/** What a provider needs to be reached; shared by save and test. */
const connectionShape = {
  type: ssoProviderTypeSchema,
  issuerUrl: issuerUrlSchema,
  clientId: z.string().trim().min(1).max(255),
  /** Write-only. Omitted keeps the stored secret. */
  clientSecret: z.string().min(1).max(1024).optional(),
};

export const updateSsoSettingsSchema = z
  .strictObject({
    ...connectionShape,
    enabled: z.boolean(),
    scopes: scopesSchema.default(SSO_DEFAULT_SCOPES),
    buttonLabel: z.string().trim().min(1).max(SSO_BUTTON_LABEL_MAX),
    autoRedirect: z.boolean().default(false),
  })
  .refine((value) => value.enabled || !value.autoRedirect, {
    path: ['autoRedirect'],
    error: 'Single sign-on must be enabled to redirect to it automatically',
  });
export type UpdateSsoSettingsInput = z.infer<typeof updateSsoSettingsSchema>;

// Not strict: the settings form sends all its fields; only the connection is used.
export const testSsoConnectionSchema = z.object(connectionShape);
export type TestSsoConnectionInput = z.infer<typeof testSsoConnectionSchema>;

export const ssoProviderSchema = z.object({
  type: ssoProviderTypeSchema,
  enabled: z.boolean(),
  issuerUrl: z.string(),
  clientId: z.string(),
  clientSecretSet: z.boolean(),
  scopes: z.string(),
  buttonLabel: z.string(),
  autoRedirect: z.boolean(),
  importedFromEnv: z.boolean(),
  updatedAt: z.iso.datetime(),
});
export type SsoProviderDto = z.infer<typeof ssoProviderSchema>;

export const adminSsoSettingsSchema = z.object({
  supportedTypes: z.array(
    z.object({ type: ssoProviderTypeSchema, label: z.string(), description: z.string() }),
  ),
  provider: ssoProviderSchema.nullable(),
  /** To register in the identity provider. Null while PUBLIC_URL is not set. */
  urls: z
    .object({
      redirectUri: z.string(),
      postLogoutRedirectUri: z.string(),
      backchannelLogoutUri: z.string(),
      localSignInUrl: z.string(),
    })
    .nullable(),
  /** LOCAL_LOGIN_ENABLED: when false, local accounts stop working once SSO is enabled. */
  localLoginEnabled: z.boolean(),
});
export type AdminSsoSettingsDto = z.infer<typeof adminSsoSettingsSchema>;

export const ssoTestStepSchema = z.object({
  name: z.enum(['discovery', 'client']),
  status: z.enum(['ok', 'warning', 'error']),
  message: z.string(),
});
export const ssoTestResultSchema = z.object({
  ok: z.boolean(),
  steps: z.array(ssoTestStepSchema),
  /** From the discovery document, when it could be read. */
  provider: z
    .object({
      issuer: z.string(),
      authorizationEndpoint: z.string(),
      endSessionEndpoint: z.string().nullable(),
      backchannelLogoutSupported: z.boolean(),
    })
    .nullable(),
});
export type SsoTestResultDto = z.infer<typeof ssoTestResultSchema>;
