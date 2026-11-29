import {
  BadRequestException,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import { problemDetailsSchema } from '@vulnfleet/shared';
import { toProblemDetails } from '../../src/common/problem-details.filter.js';

describe('toProblemDetails', () => {
  it('maps HTTP exceptions to RFC 9457 bodies', () => {
    const problem = toProblemDetails(new NotFoundException('Cluster not found'), '/api/v1/x');
    expect(problem).toEqual({
      type: 'about:blank',
      title: 'Not Found',
      status: 404,
      detail: 'Cluster not found',
      instance: '/api/v1/x',
    });
    expect(problemDetailsSchema.safeParse(problem).success).toBe(true);
  });

  it('joins validation messages', () => {
    const problem = toProblemDetails(
      new BadRequestException(['a is required', 'b is invalid']),
      '/',
    );
    expect(problem.detail).toBe('a is required; b is invalid');
  });

  it('hides details and stack traces of unexpected errors', () => {
    const problem = toProblemDetails(new Error('connection string postgres://secret'), '/');
    expect(problem).toEqual({
      type: 'about:blank',
      title: 'Internal Server Error',
      status: 500,
      instance: '/',
    });
    expect(JSON.stringify(problem)).not.toContain('secret');
  });

  it('omits the detail of server errors', () => {
    const problem = toProblemDetails(new ServiceUnavailableException('db host 10.0.0.5 down'), '/');
    expect(problem.detail).toBeUndefined();
    expect(problem.status).toBe(503);
  });
});
