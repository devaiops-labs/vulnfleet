import { Module } from '@nestjs/common';
import { UsersModule } from '../users/users.module.js';
import { GroupsController, UserAccessController } from './groups.controller.js';
import { GroupsRepository } from './groups.repository.js';
import { GroupsService } from './groups.service.js';

@Module({
  imports: [UsersModule],
  controllers: [GroupsController, UserAccessController],
  providers: [GroupsRepository, GroupsService],
})
export class GroupsModule {}
