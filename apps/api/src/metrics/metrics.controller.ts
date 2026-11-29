import { Controller, Get, Header, Inject, NotFoundException, Res } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import type { Response } from 'express';
import { Public } from '../auth/auth.decorators.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { MetricsService } from './metrics.service.js';

/**
 * Prometheus scrape endpoint. The web container does not proxy /metrics, so it is
 * reachable only inside the cluster (and the NetworkPolicy limits who may scrape).
 */
@ApiExcludeController()
@Public()
@Controller('metrics')
export class MetricsController {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(MetricsService) private readonly metrics: MetricsService,
  ) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  async scrape(@Res({ passthrough: true }) res: Response): Promise<string> {
    if (!this.env.METRICS_ENABLED) throw new NotFoundException();
    res.setHeader('Content-Type', this.metrics.contentType);
    return this.metrics.render();
  }
}
