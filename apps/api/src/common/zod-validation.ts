import { BadRequestException, type PipeTransform } from '@nestjs/common';
import { z } from 'zod';

export interface FieldError {
  path: string;
  message: string;
}

/** 400 with RFC 9457 `errors` describing each invalid field. */
export class ValidationFailedException extends BadRequestException {
  constructor(public readonly errors: FieldError[]) {
    super('Request validation failed');
  }
}

export class ZodValidationPipe<T extends z.ZodType> implements PipeTransform<unknown, z.infer<T>> {
  constructor(private readonly schema: T) {}

  transform(value: unknown): z.infer<T> {
    const result = this.schema.safeParse(value);
    if (!result.success) {
      throw new ValidationFailedException(
        result.error.issues.map((issue) => ({
          path: issue.path.map(String).join('.'),
          message: issue.message,
        })),
      );
    }
    return result.data;
  }
}

/** Shorthand: @Body(zod(schema)). */
export const zod = <T extends z.ZodType>(schema: T) => new ZodValidationPipe(schema);

/** OpenAPI schema object generated from a Zod schema. */
export function openApiSchema(schema: z.ZodType, io: 'input' | 'output' = 'output') {
  return z.toJSONSchema(schema, { target: 'openapi-3.0', io, unrepresentable: 'any' }) as Record<
    string,
    unknown
  >;
}
