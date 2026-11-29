import { argon2, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * Argon2id with the OWASP baseline (m=19 MiB, t=2, p=1), stored as a PHC string:
 * "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>". Uses Node's built-in implementation.
 */
export const ARGON2_PARAMS = { memory: 19_456, passes: 2, parallelism: 1 } as const;
const SALT_BYTES = 16;
const TAG_BYTES = 32;
const PHC = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

interface Argon2Params {
  memory: number;
  passes: number;
  parallelism: number;
}

function derive(
  password: string,
  salt: Buffer,
  params: Argon2Params,
  tagLength: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    argon2(
      'argon2id',
      { message: Buffer.from(password, 'utf8'), nonce: salt, tagLength, ...params },
      (error, key) => {
        if (error) reject(error);
        else resolve(key);
      },
    );
  });
}

const b64 = (value: Buffer) => value.toString('base64').replace(/=+$/, '');

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const hash = await derive(password, salt, ARGON2_PARAMS, TAG_BYTES);
  const { memory, passes, parallelism } = ARGON2_PARAMS;
  return `$argon2id$v=19$m=${String(memory)},t=${String(passes)},p=${String(parallelism)}$${b64(salt)}$${b64(hash)}`;
}

function parse(phc: string): { params: Argon2Params; salt: Buffer; hash: Buffer } | null {
  const match = PHC.exec(phc);
  if (!match) return null;
  const [, m, t, p, salt, hash] = match;
  return {
    params: { memory: Number(m), passes: Number(t), parallelism: Number(p) },
    salt: Buffer.from(salt ?? '', 'base64'),
    hash: Buffer.from(hash ?? '', 'base64'),
  };
}

/** Constant-time comparison. A malformed hash never verifies. */
export async function verifyPassword(password: string, phc: string): Promise<boolean> {
  const parsed = parse(phc);
  if (parsed?.hash.length !== TAG_BYTES) return false;
  const { params } = parsed;
  // Refuse absurd parameters from a tampered row instead of burning CPU and memory.
  if (params.memory > 262_144 || params.passes > 10 || params.parallelism > 8) return false;
  const actual = await derive(password, parsed.salt, params, TAG_BYTES);
  return timingSafeEqual(actual, parsed.hash);
}

/** True when the stored hash uses weaker parameters than the current ones. */
export function needsRehash(phc: string): boolean {
  const parsed = parse(phc);
  if (!parsed) return true;
  return (
    parsed.params.memory < ARGON2_PARAMS.memory ||
    parsed.params.passes < ARGON2_PARAMS.passes ||
    parsed.params.parallelism < ARGON2_PARAMS.parallelism
  );
}

let dummyHash: Promise<string> | undefined;

/**
 * Spends the same time as a real verification, so unknown usernames cannot be
 * told apart by response time.
 */
export async function verifyDummy(password: string): Promise<void> {
  dummyHash ??= hashPassword(randomBytes(16).toString('hex'));
  await verifyPassword(password, await dummyHash);
}
