import 'reflect-metadata';
import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import { Module, type INestApplicationContext } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { createUserSchema, passwordSchema, usernameSchema } from '@vulnfleet/shared';
import { AuditModule } from './audit/audit.module.js';
import { SYSTEM_ACTOR } from './auth/principal.js';
import { ConfigModule } from './config/config.module.js';
import { loadEnv } from './config/env.js';
import { CryptoModule } from './crypto/crypto.module.js';
import { PrismaModule } from './prisma/prisma.module.js';
import { SsoSettingsService } from './sso/sso-settings.service.js';
import { SsoModule } from './sso/sso.module.js';
import { UsersRepository } from './users/users.repository.js';
import { UsersModule } from './users/users.module.js';
import { UsersService } from './users/users.service.js';

const USAGE = `Vulnfleet command-line tool

Usage:
  node dist/cli.js users create --username <name> [--display-name <text>] [--email <email>]
                                [--admin] [--must-change-password]
  node dist/cli.js users reset-password --username <name> [--must-change-password]
  node dist/cli.js sso disable

"sso disable" turns single sign-on and its automatic redirect off, for when the identity
provider is unreachable or misconfigured; local accounts sign in at /login again.

The password is read from standard input: typed at a hidden prompt, or piped, e.g.
  printf '%s' "$PASSWORD" | docker compose exec -T api node dist/cli.js users create --username admin --admin
It is never accepted as an argument, so it does not end up in shell history.`;

@Module({
  imports: [ConfigModule, PrismaModule, CryptoModule, AuditModule, SsoModule, UsersModule],
})
class CliModule {}

class CliError extends Error {}

async function readPassword(prompt: string): Promise<string> {
  if (!process.stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    return Buffer.concat(chunks)
      .toString('utf8')
      .replace(/\r?\n$/, '');
  }
  const ask = (text: string) =>
    new Promise<string>((resolve) => {
      let muted = false;
      const output = new Writable({
        write(chunk: Buffer, _encoding, callback) {
          if (!muted) process.stdout.write(chunk);
          callback();
        },
      });
      const rl = createInterface({ input: process.stdin, output, terminal: true });
      rl.question(text, (answer) => {
        rl.close();
        process.stdout.write('\n');
        resolve(answer);
      });
      muted = true;
    });
  const first = await ask(prompt);
  const second = await ask('Repeat the password: ');
  if (first !== second) throw new CliError('The passwords do not match');
  return first;
}

function validPassword(password: string): string {
  const result = passwordSchema.safeParse(password);
  if (!result.success) throw new CliError(`Password: ${result.error.issues[0]?.message ?? ''}`);
  return result.data;
}

async function run(app: INestApplicationContext, argv: string[]): Promise<string> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      username: { type: 'string' },
      'display-name': { type: 'string' },
      email: { type: 'string' },
      admin: { type: 'boolean', default: false },
      'must-change-password': { type: 'boolean', default: false },
      help: { type: 'boolean', default: false },
    },
  });
  const [group, command] = positionals;
  if (!values.help && group === 'sso' && command === 'disable') {
    const changed = await app.get(SsoSettingsService).disable({ principal: SYSTEM_ACTOR });
    return changed
      ? 'Single sign-on disabled; its sessions were ended. Local accounts can sign in at /login.'
      : 'Single sign-on was not enabled; nothing changed.';
  }
  if (values.help || group !== 'users' || !command) throw new CliError(USAGE);
  const username = usernameSchema.safeParse(values.username);
  if (!username.success)
    throw new CliError(`--username: ${username.error.issues[0]?.message ?? ''}`);
  const users = app.get(UsersService);

  if (command === 'create') {
    const input = createUserSchema.safeParse({
      username: username.data,
      displayName: values['display-name'] ?? username.data,
      email: values.email ?? null,
      password: validPassword(await readPassword('Password for the new user: ')),
      isPlatformAdmin: values.admin,
      mustChangePassword: values['must-change-password'],
    });
    if (!input.success) {
      const issue = input.error.issues[0];
      throw new CliError(`${issue?.path.join('.') ?? ''}: ${issue?.message ?? ''}`);
    }
    const user = await users.createLocal(input.data, { principal: SYSTEM_ACTOR });
    return `Created local user "${user.username}"${user.isPlatformAdmin ? ' (platform admin)' : ''}.`;
  }

  if (command === 'reset-password') {
    const user = await app.get(UsersRepository).findLocalByUsername(username.data);
    if (!user) throw new CliError(`No local user named "${username.data}"`);
    const password = validPassword(await readPassword(`New password for ${user.username}: `));
    await users.resetPassword(
      user.id,
      { password, mustChangePassword: values['must-change-password'] },
      { principal: SYSTEM_ACTOR },
    );
    return `Password of "${user.username}" changed; their sessions were ended and the account unlocked.`;
  }
  throw new CliError(USAGE);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }
  loadEnv(); // readable configuration errors before Nest starts
  const app = await NestFactory.createApplicationContext(CliModule, { logger: ['error'] });
  try {
    process.stdout.write(`${await run(app, argv)}\n`);
  } finally {
    await app.close();
  }
}

main().catch((error: unknown) => {
  const message =
    error instanceof CliError
      ? error.message
      : error instanceof Error
        ? (error as { errors?: { path: string; message: string }[] }).errors
            ?.map((item) => `${item.path}: ${item.message}`)
            .join('\n') || error.message
        : String(error);
  process.stderr.write(`${message}\n`);
  process.exit(1);
});
