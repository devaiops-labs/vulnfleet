import { Module } from '@nestjs/common';
import { PolicyRepository } from './policy.repository.js';
import {
  AdminSettingsController,
  NamespaceExclusionsController,
  SettingsController,
  SuppressionsController,
} from './settings.controller.js';
import { SettingsRepository } from './settings.repository.js';
import { SettingsService } from './settings.service.js';

@Module({
  controllers: [
    SettingsController,
    AdminSettingsController,
    SuppressionsController,
    NamespaceExclusionsController,
  ],
  providers: [SettingsRepository, PolicyRepository, SettingsService],
})
export class SettingsModule {}
