import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { clusterTokenAad, DecryptionError, TokenCipher } from '../../src/crypto/token-cipher.js';

const v1 = randomBytes(32);
const v2 = randomBytes(32);
const TOKEN = 'eyJhbGciOiJSUzI1NiJ9.synthetic-token-for-tests.signature';

describe('TokenCipher (AES-256-GCM)', () => {
  const cipher = new TokenCipher(new Map([['v1', v1]]), 'v1');
  const aad = clusterTokenAad('8a6f3c2e-0000-4000-8000-000000000001');

  it('round-trips a token', () => {
    const secret = cipher.encrypt(TOKEN, aad);
    expect(secret.keyVersion).toBe('v1');
    expect(Buffer.from(secret.ciphertext).toString('utf8')).not.toContain(TOKEN);
    expect(cipher.decrypt(secret, aad)).toBe(TOKEN);
  });

  it('uses a unique 12-byte IV per encryption', () => {
    const ivs = new Set(
      Array.from({ length: 50 }, () => Buffer.from(cipher.encrypt(TOKEN, aad).iv).toString('hex')),
    );
    expect(ivs.size).toBe(50);
    expect(cipher.encrypt(TOKEN, aad).iv).toHaveLength(12);
  });

  it('binds the ciphertext to its record (associated data)', () => {
    const secret = cipher.encrypt(TOKEN, aad);
    expect(() => cipher.decrypt(secret, clusterTokenAad('another-cluster'))).toThrow(
      DecryptionError,
    );
  });

  it('detects tampering', () => {
    const secret = cipher.encrypt(TOKEN, aad);
    const tampered = Uint8Array.from(secret.ciphertext);
    tampered[0] = (tampered[0] ?? 0) ^ 0xff;
    expect(() => cipher.decrypt({ ...secret, ciphertext: tampered }, aad)).toThrow(DecryptionError);
  });

  it('supports key rotation: old ciphertexts stay readable, new ones use the active key', () => {
    const before = cipher.encrypt(TOKEN, aad);
    const rotated = new TokenCipher(
      new Map([
        ['v1', v1],
        ['v2', v2],
      ]),
      'v2',
    );
    expect(rotated.decrypt(before, aad)).toBe(TOKEN);
    expect(rotated.needsRotation(before)).toBe(true);
    const after = rotated.encrypt(TOKEN, aad);
    expect(after.keyVersion).toBe('v2');
    expect(rotated.needsRotation(after)).toBe(false);
  });

  it('fails on an unknown key version without revealing anything', () => {
    const secret = cipher.encrypt(TOKEN, aad);
    const other = new TokenCipher(new Map([['v2', v2]]), 'v2');
    try {
      other.decrypt(secret, aad);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(DecryptionError);
      expect(String(error)).not.toContain(TOKEN);
    }
  });

  it('refuses a missing active key', () => {
    expect(() => new TokenCipher(new Map([['v1', v1]]), 'v3')).toThrow(/Active key/);
  });
});
