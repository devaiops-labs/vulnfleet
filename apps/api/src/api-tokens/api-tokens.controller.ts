import {
  Body,
  Controller,
  Delete,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Inject,
  Param,
  Post,
  Req,
} from '@nestjs/common';
import { ApiBody, ApiHeader, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request } from 'express';
import {
  apiTokenListSchema,
  createApiTokenSchema,
  createdApiTokenSchema,
  type ApiTokenListDto,
  type CreateApiTokenData,
  type CreatedApiTokenDto,
} from '@vulnfleet/shared';
import { CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { ApiTokensService } from './api-tokens.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

@ApiTags('admin: settings')
@PlatformAdminOnly()
@Controller('admin/api-tokens')
export class ApiTokensController {
  constructor(@Inject(ApiTokensService) private readonly tokens: ApiTokensService) {}

  @Get()
  @ApiOperation({ summary: 'List API tokens (never the tokens themselves)' })
  @ApiResponse({ status: 200, schema: openApiSchema(apiTokenListSchema) })
  list(): Promise<ApiTokenListDto> {
    return this.tokens.list();
  }

  @Post()
  @Header('Cache-Control', 'no-store')
  @ApiOperation({ summary: 'Create a read-only API token; the answer shows it once' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createApiTokenSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(createdApiTokenSchema) })
  create(
    @Body(zod(createApiTokenSchema)) body: CreateApiTokenData,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<CreatedApiTokenDto> {
    return this.tokens.create(body, { principal, request });
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Delete an API token: it stops working at once' })
  @ApiHeader(CSRF)
  delete(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.tokens.delete(id, { principal, request });
  }
}
