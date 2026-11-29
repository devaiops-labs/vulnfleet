import { CollectorModule } from './collector.module.js';
import { runMain, startHttp } from './bootstrap.js';

runMain(() => startHttp(CollectorModule, 'collector'));
