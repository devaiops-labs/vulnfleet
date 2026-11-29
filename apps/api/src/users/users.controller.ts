import { Body, Controller, Get, Inject, Param, Patch, Post, Query, Req } from '@nestjs/common';
import { ApiBody, ApiHeader, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request } from 'express';
import {
  createUserSchema,
  resetPasswordSchema,
  updateUserSchema,
  userListQuerySchema,
  userListSchema,
  userSchema,
  type CreateUserInput,
  type Paginated,
  type ResetPasswordInput,
  type UpdateUserInput,
  type UserDto,
  type UserListQuery,
} from '@vulnfleet/shared';
import { CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { UsersService } from './users.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

@ApiTags('admin: users')
@PlatformAdminOnly()
@Controller('admin/users')
export class UsersController {
  constructor(@Inject(UsersService) private readonly users: UsersService) {}

  @Get()
  @ApiOperation({ summary: 'List users (local and single sign-on)' })
  @ApiResponse({ status: 200, schema: openApiSchema(userListSchema) })
  list(@Query(zod(userListQuerySchema)) query: UserListQuery): Promise<Paginated<UserDto>> {
    return this.users.list(query);
  }

  @Post()
  @ApiOperation({ summary: 'Create a local user. The password is write-only.' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createUserSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(userSchema) })
  create(
    @Body(zod(createUserSchema)) body: CreateUserInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<UserDto> {
    return this.users.createLocal(body, { principal, request });
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get a user' })
  @ApiResponse({ status: 200, schema: openApiSchema(userSchema) })
  get(@Param('id') id: string): Promise<UserDto> {
    return this.users.get(id);
  }

  @Patch(':id')
  @ApiOperation({ summary: 'Update a user. Disabling ends their sessions at once.' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateUserSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(userSchema) })
  update(
    @Param('id') id: string,
    @Body(zod(updateUserSchema)) body: UpdateUserInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<UserDto> {
    return this.users.update(id, body, { principal, request });
  }

  @Post(':id/password')
  @ApiOperation({ summary: 'Set a new password for a local user and end their sessions' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(resetPasswordSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(userSchema) })
  resetPassword(
    @Param('id') id: string,
    @Body(zod(resetPasswordSchema)) body: ResetPasswordInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<UserDto> {
    return this.users.resetPassword(id, body, { principal, request });
  }
}
