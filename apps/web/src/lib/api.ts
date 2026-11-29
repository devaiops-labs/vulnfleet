import { problemDetailsSchema, type ProblemDetails } from '@vulnfleet/shared';
import type { z } from 'zod';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly problem: ProblemDetails | undefined,
  ) {
    super(problem?.title ?? `Request failed with status ${status}`);
    this.name = 'ApiError';
  }
}

interface FetchJsonOptions {
  /** Status codes whose body is still parsed with the schema (e.g. 503 from readiness). */
  acceptStatuses?: readonly number[];
  signal?: AbortSignal;
}

/** Same-origin JSON fetch, validated with a shared Zod schema. */
export async function fetchJson<T extends z.ZodType>(
  path: string,
  schema: T,
  options: FetchJsonOptions = {},
): Promise<z.infer<T>> {
  const response = await fetch(path, {
    headers: { Accept: 'application/json' },
    credentials: 'same-origin',
    ...(options.signal ? { signal: options.signal } : {}),
  });
  const body: unknown = await response.json().catch(() => undefined);
  if (!response.ok && !options.acceptStatuses?.includes(response.status)) {
    const problem = problemDetailsSchema.safeParse(body);
    throw new ApiError(response.status, problem.success ? problem.data : undefined);
  }
  return schema.parse(body);
}

/** Header the API requires on every state-changing request (CSRF defense, ADR 0008). */
export const CSRF_HEADERS = { 'X-Vulnfleet-CSRF': '1' } as const;

/**
 * Same-origin POST/PATCH/PUT/DELETE with a JSON body and the CSRF header. A 204 answer
 * resolves to undefined; otherwise the body is validated with `schema` when given.
 */
export async function sendJson<T extends z.ZodType | undefined = undefined>(
  method: 'POST' | 'PATCH' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
  schema?: T,
): Promise<T extends z.ZodType ? z.infer<T> : undefined> {
  const response = await fetch(path, {
    method,
    headers: {
      Accept: 'application/json',
      ...CSRF_HEADERS,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    credentials: 'same-origin',
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const payload: unknown =
    response.status === 204 ? undefined : await response.json().catch(() => undefined);
  if (!response.ok) {
    const problem = problemDetailsSchema.safeParse(payload);
    throw new ApiError(response.status, problem.success ? problem.data : undefined);
  }
  return (schema ? schema.parse(payload) : undefined) as T extends z.ZodType
    ? z.infer<T>
    : undefined;
}

/** Human-readable message of a failed request, with field errors when there are any. */
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    const fields = error.problem?.errors?.map((item) => item.message).join(' ');
    return fields || error.problem?.detail || error.problem?.title || error.message;
  }
  return 'The API could not be reached.';
}

/**
 * Query string from defined values; arrays become comma-separated lists. An empty string
 * is kept (namespace "" selects cluster-scoped reports); pass undefined to omit a key.
 */
export function toQueryString(
  params: Record<string, string | number | boolean | readonly string[] | undefined>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      if (value.length > 0) search.set(key, value.join(','));
    } else {
      search.set(key, String(value));
    }
  }
  const text = search.toString();
  return text ? `?${text}` : '';
}
