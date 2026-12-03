import { z } from 'zod';
import { listQuerySchema, paginatedSchema } from './pagination.js';

export const PASSWORD_MIN_LENGTH = 12;
/** Upper bound keeps hashing cost bounded. */
export const PASSWORD_MAX_LENGTH = 256;

/** Local usernames: letters, digits, ".", "_", "-", "@"; compared case-insensitively. */
export const usernameSchema = z
  .string()
  .trim()
  .regex(
    /^[a-zA-Z0-9][a-zA-Z0-9._@-]{1,63}$/,
    'Must be 2-64 letters, digits, ".", "_", "-" or "@", starting with a letter or digit',
  );

export const passwordSchema = z
  .string()
  .min(PASSWORD_MIN_LENGTH, `Must be at least ${PASSWORD_MIN_LENGTH} characters`)
  .max(PASSWORD_MAX_LENGTH, `Must be at most ${PASSWORD_MAX_LENGTH} characters`);

/** Shared rule: a password must not be the username. */
export function passwordMatchesUsername(password: string, username: string): boolean {
  return password.trim().toLowerCase() === username.trim().toLowerCase();
}

export const authProviderSchema = z.enum(['local', 'oidc']);
export type AuthProviderName = z.infer<typeof authProviderSchema>;

export const authConfigSchema = z.object({
  mode: z.enum(['session', 'dev']),
  localLogin: z.boolean(),
  /** Single sign-on, when a platform admin enabled it (System > Settings > Single sign on). */
  oidc: z
    .object({
      /** Full text of the sign-in button, e.g. "Sign in with Keycloak". */
      buttonLabel: z.string(),
      /** Skip the sign-in page: the browser goes straight to the provider. */
      autoRedirect: z.boolean(),
    })
    .nullable(),
});
export type AuthConfigDto = z.infer<typeof authConfigSchema>;

export const loginSchema = z.strictObject({
  // Not validated against usernameSchema: any input gets the same generic answer.
  username: z.string().trim().min(1).max(255),
  password: z.string().min(1).max(PASSWORD_MAX_LENGTH),
});
export type LoginInput = z.infer<typeof loginSchema>;

export const changePasswordSchema = z.strictObject({
  currentPassword: z.string().min(1).max(PASSWORD_MAX_LENGTH),
  newPassword: passwordSchema,
});
export type ChangePasswordInput = z.infer<typeof changePasswordSchema>;

export const currentUserSchema = z.object({
  id: z.uuid().nullable(),
  username: z.string(),
  displayName: z.string(),
  email: z.string().nullable(),
  provider: z.enum(['local', 'oidc', 'dev']),
  isPlatformAdmin: z.boolean(),
  mustChangePassword: z.boolean(),
});
export type CurrentUserDto = z.infer<typeof currentUserSchema>;

export const logoutResultSchema = z.object({
  /** Identity provider logout page to visit next, for single sign-on sessions. */
  redirectUrl: z.url().nullable(),
});
export type LogoutResultDto = z.infer<typeof logoutResultSchema>;

// ─── Admin: users ────────────────────────────────────────────────

const emailSchema = z.email().max(254);
const displayNameSchema = z.string().trim().min(1).max(100);

export const createUserSchema = z.strictObject({
  username: usernameSchema,
  displayName: displayNameSchema,
  email: emailSchema.nullable().default(null),
  password: passwordSchema,
  isPlatformAdmin: z.boolean().default(false),
  /** The user must pick a new password at first sign-in. */
  mustChangePassword: z.boolean().default(true),
});
export type CreateUserInput = z.infer<typeof createUserSchema>;

export const updateUserSchema = z
  .strictObject({
    displayName: displayNameSchema,
    email: emailSchema.nullable(),
    isPlatformAdmin: z.boolean(),
    disabled: z.boolean(),
  })
  .partial()
  .refine((value) => Object.keys(value).length > 0, 'At least one field is required');
export type UpdateUserInput = z.infer<typeof updateUserSchema>;

export const resetPasswordSchema = z.strictObject({
  password: passwordSchema,
  mustChangePassword: z.boolean().default(true),
});
export type ResetPasswordInput = z.infer<typeof resetPasswordSchema>;

export const userSchema = z.object({
  id: z.uuid(),
  provider: authProviderSchema,
  username: z.string(),
  displayName: z.string(),
  email: z.string().nullable(),
  isPlatformAdmin: z.boolean(),
  disabled: z.boolean(),
  mustChangePassword: z.boolean(),
  /** Temporarily locked after too many failed sign-ins. */
  locked: z.boolean(),
  /** Identity provider issuer, for single sign-on users. */
  issuer: z.string().nullable(),
  lastLoginAt: z.iso.datetime().nullable(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});
export type UserDto = z.infer<typeof userSchema>;

export const userListQuerySchema = listQuerySchema(
  ['username', 'displayName', 'lastLoginAt', 'createdAt'],
  'username',
).extend({
  search: z.string().trim().max(100).optional(),
  provider: authProviderSchema.optional(),
});
export type UserListQuery = z.infer<typeof userListQuerySchema>;

export const userListSchema = paginatedSchema(userSchema);
