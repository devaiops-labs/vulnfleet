import { z } from 'zod';
import { authProviderSchema } from './auth.js';
import { listQuerySchema, paginatedSchema } from './pagination.js';

/** Kubernetes namespace name (DNS label). */
export const grantNamespaceSchema = z
  .string()
  .trim()
  .regex(
    /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/,
    'Must be a Kubernetes namespace name: 1-63 lowercase letters, digits, or hyphens',
  );

const groupNameSchema = z.string().trim().min(1).max(100);
const groupDescriptionSchema = z.string().trim().max(500);

export const createGroupSchema = z.strictObject({
  name: groupNameSchema,
  description: groupDescriptionSchema.nullable().default(null),
});
export type CreateGroupInput = z.infer<typeof createGroupSchema>;

export const updateGroupSchema = z
  .strictObject({ name: groupNameSchema, description: groupDescriptionSchema.nullable() })
  .partial()
  .refine((value) => Object.keys(value).length > 0, 'At least one field is required');
export type UpdateGroupInput = z.infer<typeof updateGroupSchema>;

export const groupSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  description: z.string().nullable(),
  memberCount: z.number().int().min(0),
  grantCount: z.number().int().min(0),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});
export type GroupDto = z.infer<typeof groupSchema>;

export const groupMemberSchema = z.object({
  userId: z.uuid(),
  username: z.string(),
  displayName: z.string(),
  provider: authProviderSchema,
  disabled: z.boolean(),
  addedAt: z.iso.datetime(),
});
export type GroupMemberDto = z.infer<typeof groupMemberSchema>;

export const grantSchema = z.object({
  id: z.uuid(),
  clusterId: z.uuid(),
  clusterName: z.string(),
  clusterDisplayName: z.string(),
  /** null: the whole cluster, including cluster-scoped reports (nodes, control plane). */
  namespace: z.string().nullable(),
  createdAt: z.iso.datetime(),
});
export type GrantDto = z.infer<typeof grantSchema>;

export const groupDetailSchema = groupSchema.extend({
  members: z.array(groupMemberSchema),
  grants: z.array(grantSchema),
});
export type GroupDetailDto = z.infer<typeof groupDetailSchema>;

export const createGrantSchema = z.strictObject({
  clusterId: z.uuid(),
  /** Omit or null for the whole cluster. */
  namespace: grantNamespaceSchema.nullable().default(null),
});
export type CreateGrantInput = z.infer<typeof createGrantSchema>;

export const groupListQuerySchema = listQuerySchema(['name', 'createdAt'], 'name').extend({
  search: z.string().trim().max(100).optional(),
});
export type GroupListQuery = z.infer<typeof groupListQuerySchema>;
export const groupListSchema = paginatedSchema(groupSchema);

/** Groups of one user and the access they add up to (admin view). */
export const userAccessSchema = z.object({
  isPlatformAdmin: z.boolean(),
  groups: z.array(z.object({ id: z.uuid(), name: z.string() })),
  grants: z.array(grantSchema.omit({ id: true, createdAt: true })),
});
export type UserAccessDto = z.infer<typeof userAccessSchema>;

// ─── Audit ───────────────────────────────────────────────────────

export const auditEventSchema = z.object({
  id: z.string(),
  occurredAt: z.iso.datetime(),
  actorUserId: z.uuid().nullable(),
  actorLabel: z.string(),
  action: z.string(),
  targetType: z.string().nullable(),
  targetId: z.string().nullable(),
  details: z.record(z.string(), z.unknown()).nullable(),
  ipAddress: z.string().nullable(),
});
export type AuditEventDto = z.infer<typeof auditEventSchema>;

export const auditEventListQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(200).default(50),
  /** Exact action ("user.login") or a prefix ending with "." ("cluster."). */
  action: z
    .string()
    .trim()
    .regex(/^[a-z_]+(\.[a-z_]*)?$/, 'Must look like "user.login" or "cluster."')
    .optional(),
  actor: z.string().trim().max(255).optional(),
  targetType: z.string().trim().max(50).optional(),
  targetId: z.string().trim().max(100).optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
});
export type AuditEventListQuery = z.infer<typeof auditEventListQuerySchema>;
export const auditEventListSchema = paginatedSchema(auditEventSchema);
