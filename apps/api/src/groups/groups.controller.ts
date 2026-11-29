import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Param,
  Patch,
  Post,
  Put,
  Query,
  Req,
} from '@nestjs/common';
import { ApiBody, ApiHeader, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request } from 'express';
import {
  createGrantSchema,
  createGroupSchema,
  grantSchema,
  groupDetailSchema,
  groupListQuerySchema,
  groupListSchema,
  groupSchema,
  updateGroupSchema,
  userAccessSchema,
  type CreateGrantInput,
  type CreateGroupInput,
  type GrantDto,
  type GroupDetailDto,
  type GroupDto,
  type GroupListQuery,
  type Paginated,
  type UpdateGroupInput,
  type UserAccessDto,
} from '@vulnfleet/shared';
import { CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { GroupsService } from './groups.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

@ApiTags('admin: groups')
@PlatformAdminOnly()
@Controller('admin/groups')
export class GroupsController {
  constructor(@Inject(GroupsService) private readonly groups: GroupsService) {}

  @Get()
  @ApiOperation({ summary: 'List groups' })
  @ApiResponse({ status: 200, schema: openApiSchema(groupListSchema) })
  list(@Query(zod(groupListQuerySchema)) query: GroupListQuery): Promise<Paginated<GroupDto>> {
    return this.groups.list(query);
  }

  @Post()
  @ApiOperation({ summary: 'Create a group' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createGroupSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(groupSchema) })
  create(
    @Body(zod(createGroupSchema)) body: CreateGroupInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<GroupDto> {
    return this.groups.create(body, { principal, request });
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get a group with its members and grants' })
  @ApiResponse({ status: 200, schema: openApiSchema(groupDetailSchema) })
  get(@Param('id') id: string): Promise<GroupDetailDto> {
    return this.groups.get(id);
  }

  @Patch(':id')
  @ApiOperation({ summary: 'Rename a group or change its description' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateGroupSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(groupSchema) })
  update(
    @Param('id') id: string,
    @Body(zod(updateGroupSchema)) body: UpdateGroupInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<GroupDto> {
    return this.groups.update(id, body, { principal, request });
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Delete a group; its members lose its grants at once' })
  @ApiHeader(CSRF)
  delete(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.groups.delete(id, { principal, request });
  }

  @Put(':id/members/:userId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Add a user to a group (idempotent)' })
  @ApiHeader(CSRF)
  addMember(
    @Param('id') id: string,
    @Param('userId') userId: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.groups.addMember(id, userId, { principal, request });
  }

  @Delete(':id/members/:userId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Remove a user from a group' })
  @ApiHeader(CSRF)
  removeMember(
    @Param('id') id: string,
    @Param('userId') userId: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.groups.removeMember(id, userId, { principal, request });
  }

  @Post(':id/grants')
  @ApiOperation({
    summary: 'Grant a cluster (namespace null) or one namespace of it to the group',
  })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createGrantSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(grantSchema) })
  addGrant(
    @Param('id') id: string,
    @Body(zod(createGrantSchema)) body: CreateGrantInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<GrantDto> {
    return this.groups.addGrant(id, body, { principal, request });
  }

  @Delete(':id/grants/:grantId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Remove a grant from the group' })
  @ApiHeader(CSRF)
  removeGrant(
    @Param('id') id: string,
    @Param('grantId') grantId: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.groups.removeGrant(id, grantId, { principal, request });
  }
}

@ApiTags('admin: users')
@PlatformAdminOnly()
@Controller('admin/users')
export class UserAccessController {
  constructor(@Inject(GroupsService) private readonly groups: GroupsService) {}

  @Get(':id/access')
  @ApiOperation({ summary: "A user's groups and effective grants" })
  @ApiResponse({ status: 200, schema: openApiSchema(userAccessSchema) })
  access(@Param('id') id: string): Promise<UserAccessDto> {
    return this.groups.accessOf(id);
  }
}
