import { Module } from '@nestjs/common';
import { SessionService } from '../auth/session.service.js';
import { SessionsRepository } from '../auth/sessions.repository.js';
import { UsersController } from './users.controller.js';
import { UsersRepository } from './users.repository.js';
import { UsersService } from './users.service.js';

/** Users and their sessions. Also loaded by the command-line tool (src/cli.ts). */
@Module({
  controllers: [UsersController],
  providers: [UsersRepository, UsersService, SessionsRepository, SessionService],
  exports: [UsersRepository, UsersService, SessionService],
})
export class UsersModule {}
