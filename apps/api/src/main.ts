import { AppModule } from './app.module.js';
import { runMain, startHttp } from './bootstrap.js';

runMain(() => startHttp(AppModule, 'api'));
