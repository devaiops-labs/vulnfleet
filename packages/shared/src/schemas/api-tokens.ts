import { z } from 'zod';

/** Read-only API tokens for automation (docs/adr/0026). */

/** Every token starts with this, so it is easy to recognize (and to scan for leaks). */
export const API_TOKEN_PREFIX = 'vfl_';
/** Longest a token can last. */
export const API_TOKEN_MAX_DAYS = 366;

export const createApiTokenSchema = z
  .strictObject({
    name: z.string().trim().min(1).max(100),
    description: z
      .string()
      .trim()
      .max(500)
      .nullable()
      .default(null)
      .transform((value) => (value === '' ? null : value)),
    /** Reads every cluster, including clusters registered later. */
    allClusters: z.boolean().default(false),
    /** The token sees what these groups are granted. */
    groupIds: z.array(z.uuid()).max(50).default([]),
    expiresAt: z.iso.datetime({ offset: true }),
  })
  .refine((value) => value.allClusters !== value.groupIds.length > 0, {
    path: ['groupIds'],
    error: 'Choose every cluster, or at least one group',
  });
export type CreateApiTokenInput = z.input<typeof createApiTokenSchema>;
export type CreateApiTokenData = z.output<typeof createApiTokenSchema>;

export const apiTokenSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  description: z.string().nullable(),
  /** First characters of the token, to recognize it. */
  hint: z.string(),
  allClusters: z.boolean(),
  groups: z.array(z.object({ id: z.uuid(), name: z.string() })),
  /** False once expiresAt has passed. */
  active: z.boolean(),
  expiresAt: z.iso.datetime(),
  lastUsedAt: z.iso.datetime().nullable(),
  createdAt: z.iso.datetime(),
  createdBy: z.string().nullable(),
});
export type ApiTokenDto = z.infer<typeof apiTokenSchema>;

/** Only the answer to the creation carries the token: it cannot be read again. */
export const createdApiTokenSchema = apiTokenSchema.extend({ token: z.string() });
export type CreatedApiTokenDto = z.infer<typeof createdApiTokenSchema>;

export const apiTokenListSchema = z.object({ items: z.array(apiTokenSchema) });
export type ApiTokenListDto = z.infer<typeof apiTokenListSchema>;
