import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import type { Request } from 'express';
import type {
  ClusterDto,
  ClusterListQuery,
  ConnectionTestDto,
  CreateClusterInput,
  Paginated,
  SyncRunDto,
  SyncRunListQuery,
  UpdateClusterInput,
} from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import type { Principal } from '../auth/principal.js';
import { ValidationFailedException, type FieldError } from '../common/zod-validation.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { clusterTokenAad, TokenCipherService } from '../crypto/token-cipher.js';
import { AddressPolicy } from '../k8s/address-policy.js';
import { inspectCaBundle } from './ca-certificate.js';
import { toClusterDto, toConnectionTestDto, toSyncRunDto } from './cluster.mapper.js';
import {
  ClusterNameTakenError,
  ClustersRepository,
  type ClusterRecord,
} from './clusters.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface Actor {
  principal: Principal;
  request: Request;
}

@Injectable()
export class ClustersService {
  private readonly addressPolicy: AddressPolicy;

  constructor(
    @Inject(ENV) env: Env,
    @Inject(ClustersRepository) private readonly repository: ClustersRepository,
    @Inject(TokenCipherService) private readonly cipher: TokenCipherService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {
    this.addressPolicy = new AddressPolicy({ allowLoopback: env.CLUSTER_URL_ALLOW_LOOPBACK });
  }

  async create(input: CreateClusterInput, actor: Actor): Promise<ClusterDto> {
    this.validateConnectionFields(input);
    const id = randomUUID();
    const token = this.encryptToken(id, input.token);
    let cluster: ClusterRecord;
    try {
      cluster = await this.repository.create({
        id,
        name: input.name,
        displayName: input.displayName,
        apiUrl: input.apiUrl,
        caCertPem: input.caCertPem,
        syncIntervalSeconds: input.syncIntervalSeconds,
        enabled: input.enabled,
        tokenUpdatedAt: new Date(),
        ...token,
      });
    } catch (error) {
      if (error instanceof ClusterNameTakenError) {
        throw new ConflictException(`A cluster named "${input.name}" already exists`);
      }
      throw error;
    }
    await this.audit.record({
      ...actor,
      action: 'cluster.created',
      targetType: 'cluster',
      targetId: id,
      details: { name: input.name, apiUrl: input.apiUrl, enabled: input.enabled },
    });
    return toClusterDto(cluster);
  }

  async list(query: ClusterListQuery): Promise<Paginated<ClusterDto>> {
    const { items, total } = await this.repository.list(query);
    const now = new Date();
    return {
      items: items.map((cluster) => toClusterDto(cluster, now)),
      page: query.page,
      pageSize: query.pageSize,
      total,
    };
  }

  async get(id: string): Promise<ClusterDto> {
    return toClusterDto(await this.findOrThrow(id));
  }

  async update(id: string, input: UpdateClusterInput, actor: Actor): Promise<ClusterDto> {
    const current = await this.findOrThrow(id);
    this.validateConnectionFields(input);
    const changed = Object.keys(input).filter(
      (key) => input[key as keyof UpdateClusterInput] !== current[key as keyof ClusterRecord],
    );
    const cluster = await this.repository.update(id, {
      ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
      ...(input.apiUrl !== undefined ? { apiUrl: input.apiUrl } : {}),
      ...(input.caCertPem !== undefined ? { caCertPem: input.caCertPem } : {}),
      ...(input.syncIntervalSeconds !== undefined
        ? { syncIntervalSeconds: input.syncIntervalSeconds }
        : {}),
      ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
    });
    await this.audit.record({
      ...actor,
      action: 'cluster.updated',
      targetType: 'cluster',
      targetId: id,
      details: {
        name: current.name,
        changedFields: changed,
        ...(input.apiUrl !== undefined ? { apiUrl: input.apiUrl } : {}),
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
      },
    });
    return toClusterDto(cluster);
  }

  async replaceToken(id: string, token: string, actor: Actor): Promise<ClusterDto> {
    const current = await this.findOrThrow(id);
    const cluster = await this.repository.update(id, {
      ...this.encryptToken(id, token),
      tokenUpdatedAt: new Date(),
    });
    await this.audit.record({
      ...actor,
      action: 'cluster.token_replaced',
      targetType: 'cluster',
      targetId: id,
      details: { name: current.name },
    });
    return toClusterDto(cluster);
  }

  async delete(id: string, actor: Actor): Promise<void> {
    const current = await this.findOrThrow(id);
    await this.repository.delete(id);
    await this.audit.record({
      ...actor,
      action: 'cluster.deleted',
      targetType: 'cluster',
      targetId: id,
      details: { name: current.name, apiUrl: current.apiUrl },
    });
  }

  async requestSync(id: string, actor: Actor): Promise<ClusterDto> {
    const current = await this.findOrThrow(id);
    const cluster = await this.repository.requestSync(id, new Date());
    await this.audit.record({
      ...actor,
      action: 'cluster.sync_requested',
      targetType: 'cluster',
      targetId: id,
      details: { name: current.name },
    });
    return toClusterDto(cluster);
  }

  async listSyncRuns(id: string, query: SyncRunListQuery): Promise<Paginated<SyncRunDto>> {
    await this.findOrThrow(id);
    const { items, total } = await this.repository.listSyncRuns(id, query);
    return { items: items.map(toSyncRunDto), page: query.page, pageSize: query.pageSize, total };
  }

  async requestConnectionTest(id: string, actor: Actor): Promise<ConnectionTestDto> {
    const current = await this.findOrThrow(id);
    const test = await this.repository.createConnectionTest(randomUUID(), id);
    await this.audit.record({
      ...actor,
      action: 'cluster.connection_test_requested',
      targetType: 'cluster',
      targetId: id,
      details: { name: current.name, testId: test.id },
    });
    return toConnectionTestDto(test);
  }

  async getConnectionTest(id: string, testId: string): Promise<ConnectionTestDto> {
    if (!UUID.test(id) || !UUID.test(testId))
      throw new NotFoundException('Connection test not found');
    const test = await this.repository.findConnectionTest(id, testId);
    if (!test) throw new NotFoundException('Connection test not found');
    return toConnectionTestDto(test);
  }

  private async findOrThrow(id: string): Promise<ClusterRecord> {
    const cluster = UUID.test(id) ? await this.repository.findById(id) : null;
    if (!cluster) throw new NotFoundException('Cluster not found');
    return cluster;
  }

  private encryptToken(clusterId: string, token: string) {
    const encrypted = this.cipher.encrypt(token, clusterTokenAad(clusterId));
    return {
      tokenCiphertext: encrypted.ciphertext,
      tokenIv: encrypted.iv,
      tokenAuthTag: encrypted.authTag,
      tokenKeyVersion: encrypted.keyVersion,
    };
  }

  private validateConnectionFields(input: {
    apiUrl?: string | undefined;
    caCertPem?: string | undefined;
  }): void {
    const errors: FieldError[] = [];
    if (input.apiUrl !== undefined) {
      const problem = this.addressPolicy.checkUrl(input.apiUrl);
      if (problem) errors.push({ path: 'apiUrl', message: `Cluster API URL ${problem}` });
    }
    if (input.caCertPem !== undefined && !inspectCaBundle(input.caCertPem)) {
      errors.push({ path: 'caCertPem', message: 'Must contain valid PEM X.509 certificates' });
    }
    if (errors.length > 0) throw new ValidationFailedException(errors);
  }
}
