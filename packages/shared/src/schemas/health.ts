import { z } from 'zod';

export const healthCheckStatusSchema = z.enum(['up', 'down']);

export const healthResponseSchema = z.object({
  status: healthCheckStatusSchema,
  checks: z.record(
    z.string(),
    z.object({
      status: healthCheckStatusSchema,
      durationMs: z.number().nonnegative(),
      error: z.string().optional(),
    }),
  ),
  version: z.string(),
  timestamp: z.iso.datetime(),
});

export type HealthCheckStatus = z.infer<typeof healthCheckStatusSchema>;
export type HealthResponse = z.infer<typeof healthResponseSchema>;
