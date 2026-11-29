import { Inject, Injectable } from '@nestjs/common';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { clusterTokenAad, TokenCipherService } from '../crypto/token-cipher.js';
import { AddressPolicy } from '../k8s/address-policy.js';
import { ClusterClient } from '../k8s/cluster-client.js';
import type { ClusterCredentials } from './sync.repository.js';

/** Builds clients for stored clusters. Decrypted tokens never leave this boundary. */
@Injectable()
export class ClusterClientFactory {
  private readonly addressPolicy: AddressPolicy;

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(TokenCipherService) private readonly cipher: TokenCipherService,
  ) {
    this.addressPolicy = new AddressPolicy({ allowLoopback: env.CLUSTER_URL_ALLOW_LOOPBACK });
  }

  create(credentials: ClusterCredentials): ClusterClient {
    const token = this.cipher.decrypt(
      {
        ciphertext: credentials.tokenCiphertext,
        iv: credentials.tokenIv,
        authTag: credentials.tokenAuthTag,
        keyVersion: credentials.tokenKeyVersion,
      },
      clusterTokenAad(credentials.id),
    );
    return new ClusterClient(
      { apiUrl: credentials.apiUrl, caCertPem: credentials.caCertPem, token },
      {
        timeoutMs: this.env.SYNC_REQUEST_TIMEOUT_MS,
        maxResponseBytes: this.env.SYNC_MAX_RESPONSE_BYTES,
        maxRetries: this.env.SYNC_MAX_RETRIES,
        retryBaseDelayMs: this.env.SYNC_RETRY_BASE_DELAY_MS,
        addressPolicy: this.addressPolicy,
      },
    );
  }
}
