import type { Grant } from '../access/access-scope.js';

export type PrincipalProvider = 'dev' | 'local' | 'oidc' | 'token';

/** The authenticated caller of a request. */
export interface Principal {
  /** Internal user id. Null for the development provider (no user record). */
  userId: string | null;
  /** Label stored in audit records (the username). */
  label: string;
  displayName?: string;
  email?: string | null;
  isPlatformAdmin: boolean;
  provider: PrincipalProvider;
  /** Session id (sha256 of the cookie value), for session-based principals. */
  sessionId?: string;
  /** Local accounts only: every route but the password change is refused until it changes. */
  mustChangePassword?: boolean;
  /**
   * Development provider only: grants given in the X-Vulnfleet-Dev-Grants header, to try
   * restricted scopes before groups exist (Phase 4). Present means "not an admin".
   */
  devGrants?: readonly Grant[];
  /** API tokens only (docs/adr/0026): read-only, never a platform admin. */
  apiToken?: { readonly id: string; readonly allClusters: boolean };
}

/** Who did something, for audit records: a principal, the system, or an anonymous attempt. */
export type Actor = Pick<Principal, 'userId' | 'label'>;

export const SYSTEM_ACTOR: Actor = { userId: null, label: 'system' };
export const ANONYMOUS_ACTOR: Actor = { userId: null, label: 'anonymous' };

export interface RequestWithPrincipal {
  principal?: Principal;
}
