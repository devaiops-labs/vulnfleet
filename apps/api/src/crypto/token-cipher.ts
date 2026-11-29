import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';

export interface EncryptedSecret {
  ciphertext: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  authTag: Uint8Array<ArrayBuffer>;
  keyVersion: string;
}

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;

export class DecryptionError extends Error {
  constructor(reason: string) {
    super(`Secret could not be decrypted: ${reason}`);
    this.name = 'DecryptionError';
  }
}

/**
 * AES-256-GCM with a unique random IV per encryption and a versioned key, so keys
 * can be rotated. `associatedData` binds a ciphertext to its record (for example the
 * cluster id): a ciphertext copied to another record fails authentication.
 */
export class TokenCipher {
  constructor(
    private readonly keys: ReadonlyMap<string, Buffer>,
    private readonly activeVersion: string,
  ) {
    if (!keys.has(activeVersion)) {
      throw new Error(`Active key version "${activeVersion}" is not configured`);
    }
  }

  get activeKeyVersion(): string {
    return this.activeVersion;
  }

  encrypt(plaintext: string, associatedData: string): EncryptedSecret {
    const key = this.keys.get(this.activeVersion);
    if (!key) throw new Error('Active key is missing');
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_BYTES });
    cipher.setAAD(Buffer.from(associatedData, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return {
      ciphertext: Uint8Array.from(ciphertext),
      iv: Uint8Array.from(iv),
      authTag: Uint8Array.from(cipher.getAuthTag()),
      keyVersion: this.activeVersion,
    };
  }

  decrypt(secret: EncryptedSecret, associatedData: string): string {
    const key = this.keys.get(secret.keyVersion);
    if (!key) throw new DecryptionError(`unknown key version "${secret.keyVersion}"`);
    if (secret.iv.length !== IV_BYTES || secret.authTag.length !== AUTH_TAG_BYTES) {
      throw new DecryptionError('malformed record');
    }
    try {
      const decipher = createDecipheriv(ALGORITHM, key, secret.iv, {
        authTagLength: AUTH_TAG_BYTES,
      });
      decipher.setAAD(Buffer.from(associatedData, 'utf8'));
      decipher.setAuthTag(secret.authTag);
      return Buffer.concat([decipher.update(secret.ciphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new DecryptionError('authentication failed');
    }
  }

  /** True when the secret should be re-encrypted with the active key. */
  needsRotation(secret: Pick<EncryptedSecret, 'keyVersion'>): boolean {
    return secret.keyVersion !== this.activeVersion;
  }
}

export function clusterTokenAad(clusterId: string): string {
  return `vulnfleet:cluster-token:${clusterId}`;
}

@Injectable()
export class TokenCipherService extends TokenCipher {
  constructor(@Inject(ENV) env: Env) {
    super(env.TOKEN_ENCRYPTION_KEYS, env.TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION);
  }
}
