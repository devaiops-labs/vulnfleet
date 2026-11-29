import { z } from 'zod';

export const MAX_PAGE_SIZE = 200;

/** Builds the query schema of a paginated, sortable list. */
export function listQuerySchema<const TSort extends readonly [string, ...string[]]>(
  sortFields: TSort,
  defaultSort: `${TSort[number]}` | `-${TSort[number]}`,
) {
  const sortValues = sortFields.flatMap((field) => [field, `-${field}`]) as [string, ...string[]];
  return z.object({
    page: z.coerce.number().int().min(1).default(1),
    pageSize: z.coerce.number().int().min(1).max(MAX_PAGE_SIZE).default(50),
    sort: z.enum(sortValues).default(defaultSort),
  });
}

export function paginatedSchema<T extends z.ZodType>(item: T) {
  return z.object({
    items: z.array(item),
    page: z.number().int().min(1),
    pageSize: z.number().int().min(1),
    total: z.number().int().min(0),
  });
}

export interface Paginated<T> {
  items: T[];
  page: number;
  pageSize: number;
  total: number;
}

/** Splits "-field" into a field name and a direction. */
export function parseSort(sort: string): { field: string; direction: 'asc' | 'desc' } {
  return sort.startsWith('-')
    ? { field: sort.slice(1), direction: 'desc' }
    : { field: sort, direction: 'asc' };
}
