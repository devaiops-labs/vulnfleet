import {
  Catch,
  HttpException,
  HttpStatus,
  Logger,
  type ArgumentsHost,
  type ExceptionFilter,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { PROBLEM_CONTENT_TYPE, type ProblemDetails } from '@vulnfleet/shared';
import { ValidationFailedException } from './zod-validation.js';

const STATUS_TITLES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  409: 'Conflict',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  422: 'Unprocessable Content',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  503: 'Service Unavailable',
};

export function titleForStatus(status: number): string {
  return STATUS_TITLES[status] ?? (status >= 500 ? 'Internal Server Error' : 'Error');
}

/** Builds an RFC 9457 body from any thrown value. Never includes stack traces. */
export function toProblemDetails(exception: unknown, instance: string): ProblemDetails {
  if (exception instanceof HttpException) {
    const status = exception.getStatus();
    const response = exception.getResponse();
    const detail =
      typeof response === 'string'
        ? response
        : typeof response === 'object' && 'message' in response
          ? Array.isArray(response.message)
            ? response.message.join('; ')
            : String(response.message)
          : undefined;
    const problem: ProblemDetails = {
      type: 'about:blank',
      title: titleForStatus(status),
      status,
      instance,
    };
    // 5xx details may describe internals; only client errors carry a detail.
    if (detail !== undefined && status < 500 && detail !== titleForStatus(status)) {
      problem.detail = detail;
    }
    if (exception instanceof ValidationFailedException) {
      problem.errors = exception.errors;
    }
    return problem;
  }
  return {
    type: 'about:blank',
    title: titleForStatus(HttpStatus.INTERNAL_SERVER_ERROR),
    status: HttpStatus.INTERNAL_SERVER_ERROR,
    instance,
  };
}

@Catch()
export class ProblemDetailsFilter implements ExceptionFilter {
  private readonly logger = new Logger(ProblemDetailsFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();
    const instance = (request.originalUrl || request.url).split('?')[0] ?? '/';
    const problem = toProblemDetails(exception, instance);

    if (problem.status >= 500) {
      this.logger.error(
        { err: exception, path: instance, method: request.method },
        'Unhandled error while processing request',
      );
    }

    response.status(problem.status).type(PROBLEM_CONTENT_TYPE).json(problem);
  }
}
