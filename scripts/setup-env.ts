// Creates .env for local development from .env.example and fills in a fresh,
// random TOKEN_ENCRYPTION_KEYS when it is empty. Never overwrites a key that
// is already set. Uses only Node built-ins, so it runs before "pnpm install":
//   node scripts/setup-env.ts      (or: pnpm setup:env)
import { randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const envPath = `${root}.env`;
const examplePath = `${root}.env.example`;

if (!existsSync(envPath)) {
  copyFileSync(examplePath, envPath);
  console.log('Created .env from .env.example');
}

const content = readFileSync(envPath, 'utf8');
const line = /^TOKEN_ENCRYPTION_KEYS=(.*)$/m;
const current = line.exec(content);
if (current?.[1]?.trim()) {
  console.log('TOKEN_ENCRYPTION_KEYS is already set in .env; left unchanged');
} else {
  const value = `v1:${randomBytes(32).toString('base64')}`;
  const updated = current
    ? content.replace(line, `TOKEN_ENCRYPTION_KEYS=${value}`)
    : `${content.trimEnd()}\nTOKEN_ENCRYPTION_KEYS=${value}\nTOKEN_ENCRYPTION_ACTIVE_KEY_VERSION=v1\n`;
  writeFileSync(envPath, updated);
  console.log('Generated a development TOKEN_ENCRYPTION_KEYS in .env (key version v1)');
  console.log(
    'Keep it: tokens of clusters registered with this key cannot be decrypted without it.',
  );
}
