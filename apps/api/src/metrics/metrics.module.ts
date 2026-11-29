import { type DynamicModule, Module } from '@nestjs/common';
import { ClusterMetricsRepository } from './cluster-metrics.repository.js';
import { MetricsController } from './metrics.controller.js';
import { METRICS_COMPONENT, MetricsService, type MetricsComponent } from './metrics.service.js';

/** One registry per process; the collector also exports per-cluster gauges. */
@Module({})
export class MetricsModule {
  static forRoot(component: MetricsComponent): DynamicModule {
    return {
      module: MetricsModule,
      global: true,
      controllers: [MetricsController],
      providers: [
        { provide: METRICS_COMPONENT, useValue: component },
        MetricsService,
        ClusterMetricsRepository,
      ],
      exports: [MetricsService],
    };
  }
}
