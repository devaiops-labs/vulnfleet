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
  clusterListQuerySchema,
  clusterListSchema,
  clusterSchema,
  connectionTestSchema,
  createClusterSchema,
  syncRunListQuerySchema,
  syncRunListSchema,
  updateClusterSchema,
  updateClusterTokenSchema,
  type ClusterDto,
  type ClusterListQuery,
  type ConnectionTestDto,
  type CreateClusterInput,
  type Paginated,
  type SyncRunDto,
  type SyncRunListQuery,
  type UpdateClusterInput,
  type UpdateClusterTokenInput,
} from '@vulnfleet/shared';
import { CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { ClustersService } from './clusters.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

@ApiTags('admin: clusters')
@PlatformAdminOnly()
@Controller('admin/clusters')
export class ClustersController {
  constructor(@Inject(ClustersService) private readonly clusters: ClustersService) {}

  @Get()
  @ApiOperation({ summary: 'List clusters' })
  @ApiResponse({ status: 200, schema: openApiSchema(clusterListSchema) })
  list(
    @Query(zod(clusterListQuerySchema)) query: ClusterListQuery,
  ): Promise<Paginated<ClusterDto>> {
    return this.clusters.list(query);
  }

  @Post()
  @ApiOperation({ summary: 'Register a cluster. The token is write-only.' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createClusterSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(clusterSchema) })
  create(
    @Body(zod(createClusterSchema)) body: CreateClusterInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<ClusterDto> {
    return this.clusters.create(body, { principal, request });
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get a cluster' })
  @ApiResponse({ status: 200, schema: openApiSchema(clusterSchema) })
  get(@Param('id') id: string): Promise<ClusterDto> {
    return this.clusters.get(id);
  }

  @Patch(':id')
  @ApiOperation({ summary: 'Update cluster settings (not the token)' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateClusterSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(clusterSchema) })
  update(
    @Param('id') id: string,
    @Body(zod(updateClusterSchema)) body: UpdateClusterInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<ClusterDto> {
    return this.clusters.update(id, body, { principal, request });
  }

  @Put(':id/token')
  @ApiOperation({ summary: 'Replace the ServiceAccount token (write-only)' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateClusterTokenSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(clusterSchema) })
  replaceToken(
    @Param('id') id: string,
    @Body(zod(updateClusterTokenSchema)) body: UpdateClusterTokenInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<ClusterDto> {
    return this.clusters.replaceToken(id, body.token, { principal, request });
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Delete a cluster and all of its data (audit records are kept)' })
  @ApiHeader(CSRF)
  async delete(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    await this.clusters.delete(id, { principal, request });
  }

  @Post(':id/sync')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({ summary: 'Ask the collector to sync this cluster as soon as possible' })
  @ApiHeader(CSRF)
  @ApiResponse({ status: 202, schema: openApiSchema(clusterSchema) })
  requestSync(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<ClusterDto> {
    return this.clusters.requestSync(id, { principal, request });
  }

  @Get(':id/sync-runs')
  @ApiOperation({ summary: 'List sync runs of a cluster' })
  @ApiResponse({ status: 200, schema: openApiSchema(syncRunListSchema) })
  listSyncRuns(
    @Param('id') id: string,
    @Query(zod(syncRunListQuerySchema)) query: SyncRunListQuery,
  ): Promise<Paginated<SyncRunDto>> {
    return this.clusters.listSyncRuns(id, query);
  }

  @Post(':id/connection-tests')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Request a connection test. The collector runs it; poll the returned test.',
  })
  @ApiHeader(CSRF)
  @ApiResponse({ status: 202, schema: openApiSchema(connectionTestSchema) })
  requestConnectionTest(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<ConnectionTestDto> {
    return this.clusters.requestConnectionTest(id, { principal, request });
  }

  @Get(':id/connection-tests/:testId')
  @ApiOperation({ summary: 'Get a connection test result' })
  @ApiResponse({ status: 200, schema: openApiSchema(connectionTestSchema) })
  getConnectionTest(
    @Param('id') id: string,
    @Param('testId') testId: string,
  ): Promise<ConnectionTestDto> {
    return this.clusters.getConnectionTest(id, testId);
  }
}
