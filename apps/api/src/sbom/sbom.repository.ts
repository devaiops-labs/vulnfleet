import { Inject, Injectable } from '@nestjs/common';
import {
  NO_LICENSE,
  parseSort,
  type SbomComponentExportQuery,
  type SbomFilter,
  type SbomImageListQuery,
} from '@vulnfleet/shared';
import type { AccessScope } from '../access/access-scope.js';
import { clusterScopeCondition, scopeCondition } from '../access/scope-sql.js';
import { containsPattern, visible } from '../dashboard/dashboard.repository.js';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/**
 * Read-only queries of the SBOM area (docs/adr/0021). Every query starts from the SBOM
 * reports the caller may see (visibleSboms): in scope, current (not superseded), and not in
 * an excluded namespace. Components are stored once per image SBOM and inherit that
 * visibility.
 */

export interface SbomComponentFilter extends SbomFilter {
  type?: string | undefined;
  ecosystem?: string | undefined;
  license?: string | undefined;
  imageId?: string | undefined;
  vulnerable?: boolean | undefined;
  sort?: string | undefined;
}

export interface SbomComponentRow {
  id: string;
  name: string;
  group: string | null;
  version: string;
  type: string;
  ecosystem: string;
  purl: string | null;
  licenses: string[] | null;
  imageId: string;
  registry: string;
  repository: string;
  tag: string;
  digest: string;
  workloads: number;
  clusters: number;
  vulnerabilities: number;
}

export interface SbomImageRow {
  id: string;
  imageSbomId: string;
  registry: string;
  repository: string;
  tag: string;
  digest: string;
  osFamily: string | null;
  osName: string | null;
  componentCount: number;
  dependencyCount: number;
  licenses: number;
  workloads: number;
  clusters: number;
  specVersion: string | null;
  scannerName: string;
  scannerVersion: string;
  bomBytes: number;
  scannedAt: Date;
}

export interface SbomWorkloadRow {
  imageSbomId: string;
  resourceKind: string;
  resourceName: string;
  containerName: string;
}

export interface SbomClusterRow {
  id: string;
  name: string;
  displayName: string;
  sbomStatus: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED' | null;
  sbomError: string | null;
  sbomSyncedAt: Date | null;
  reports: number;
}

/** Same identity as imageKeyOf() in the collector: the digest, else the reference. */
function imageKey(alias: string): Prisma.Sql {
  const a = Prisma.raw(alias);
  return Prisma.sql`(CASE WHEN ${a}.digest <> '' THEN ${a}.digest
    ELSE 'ref:' || ${a}.registry || '/' || ${a}.repository || ':' || ${a}.tag END)`;
}

const and = (conditions: Prisma.Sql[]) =>
  conditions.length === 0 ? Prisma.sql`TRUE` : Prisma.join(conditions, ' AND ');

function locationConditions(
  alias: 'sr' | 'f',
  filter: Pick<SbomFilter, 'clusterId' | 'namespace'>,
): Prisma.Sql[] {
  const t = Prisma.raw(alias);
  const conditions: Prisma.Sql[] = [];
  if (filter.clusterId) conditions.push(Prisma.sql`${t}."clusterId" = ${filter.clusterId}::uuid`);
  if (filter.namespace !== undefined)
    conditions.push(Prisma.sql`${t}.namespace = ${filter.namespace}`);
  return conditions;
}

/**
 * Image SBOMs behind the visible reports, with their workloads and clusters. The image
 * shown for one is the one of its most recent visible report.
 */
function visibleReports(
  scope: AccessScope,
  filter: Pick<SbomFilter, 'clusterId' | 'namespace'>,
): Prisma.Sql {
  return and([
    scopeCondition(scope, 'sr'),
    Prisma.sql`NOT sr.superseded AND NOT sr.excluded`,
    ...locationConditions('sr', filter),
  ]);
}

function visibleSboms(
  scope: AccessScope,
  filter: Pick<SbomFilter, 'clusterId' | 'namespace'> & { imageQuery?: string | undefined },
): Prisma.Sql {
  const conditions = [visibleReports(scope, filter)];
  if (filter.imageQuery) {
    const pattern = containsPattern(filter.imageQuery);
    conditions.push(Prisma.sql`(sr."resourceName" ILIKE ${pattern} OR sr."imageId" IN (
      SELECT qi.id FROM images qi WHERE qi.repository ILIKE ${pattern}
        OR qi.registry ILIKE ${pattern} OR qi.tag ILIKE ${pattern} OR qi.digest ILIKE ${pattern}))`);
  }
  return Prisma.sql`
    SELECT sr."imageSbomId", COUNT(*)::int AS workloads,
           COUNT(DISTINCT sr."clusterId")::int AS clusters,
           (array_agg(sr."imageId" ORDER BY sr."reportUpdatedAt" DESC, sr.id))[1] AS "imageId",
           MAX(sr."reportUpdatedAt") AS "scannedAt"
    FROM sbom_reports sr
    WHERE ${and(conditions)}
    GROUP BY sr."imageSbomId"`;
}

/** Image SBOM of an image id: the one with the same digest (or reference). */
const sbomOfImage = (imageId: string) => Prisma.sql`(
  SELECT s2.id FROM image_sboms s2 JOIN images ii ON ${imageKey('ii')} = s2."imageKey"
  WHERE ii.id = ${imageId}::uuid)`;

/**
 * Counted findings in scope for component c of image SBOM s: same image (by digest),
 * package name (maven "group:name", npm "@scope/name"), and installed version (an rpm
 * epoch "1:" is ignored).
 */
function vulnerabilityMatch(scope: AccessScope, filter: SbomFilter): Prisma.Sql {
  return Prisma.sql`
    FROM findings f
    JOIN vulnerability_reports vr ON vr.id = f."reportId"
    JOIN images vi ON vi.id = vr."imageId"
    WHERE ${and([visible(scope, 'f'), ...locationConditions('f', filter)])}
      AND f."packageName" IN (c.name, c."group" || ':' || c.name, c."group" || '/' || c.name)
      AND (f."installedVersion" = c.version
           OR regexp_replace(f."installedVersion", '^[0-9]+:', '') = c.version)
      AND ${imageKey('vi')} = s."imageKey"`;
}

function componentConditions(scope: AccessScope, filter: SbomComponentFilter): Prisma.Sql {
  const conditions: Prisma.Sql[] = [];
  if (filter.q) {
    const pattern = containsPattern(filter.q);
    conditions.push(
      Prisma.sql`(c.name ILIKE ${pattern} OR c.purl ILIKE ${pattern} OR c."group" ILIKE ${pattern})`,
    );
  }
  if (filter.type) conditions.push(Prisma.sql`c.type = ${filter.type.toLowerCase()}`);
  if (filter.ecosystem)
    conditions.push(Prisma.sql`c.ecosystem = ${filter.ecosystem.toLowerCase()}`);
  if (filter.license === NO_LICENSE) {
    conditions.push(Prisma.sql`COALESCE(cardinality(c.licenses), 0) = 0`);
  } else if (filter.license) {
    conditions.push(Prisma.sql`${filter.license} = ANY(c.licenses)`);
  }
  if (filter.imageId)
    conditions.push(Prisma.sql`c."imageSbomId" IN ${sbomOfImage(filter.imageId)}`);
  if (filter.vulnerable !== undefined) {
    const exists = Prisma.sql`EXISTS (SELECT 1 ${vulnerabilityMatch(scope, filter)})`;
    conditions.push(filter.vulnerable ? exists : Prisma.sql`NOT ${exists}`);
  }
  return and(conditions);
}

const COMPONENT_SORT: Record<string, Prisma.Sql> = {
  name: Prisma.sql`c.name`,
  version: Prisma.sql`c.version`,
  type: Prisma.sql`c.type`,
  ecosystem: Prisma.sql`c.ecosystem`,
  image: Prisma.sql`i.repository`,
};

const IMAGE_SORT: Record<string, Prisma.Sql> = {
  reference: Prisma.sql`i.repository`,
  components: Prisma.sql`s."componentCount"`,
  workloads: Prisma.sql`vs.workloads`,
  scannedAt: Prisma.sql`vs."scannedAt"`,
};

function orderBy(sort: string, columns: Record<string, Prisma.Sql>, tie: Prisma.Sql): Prisma.Sql {
  const { field, direction } = parseSort(sort);
  const column = columns[field];
  if (!column) throw new Error(`Unsupported sort field: ${field}`);
  return Prisma.sql`ORDER BY ${column} ${Prisma.raw(direction === 'desc' ? 'DESC' : 'ASC')} NULLS LAST, ${tie}`;
}

const COMPONENT_COLUMNS = Prisma.sql`
  c.id::text AS id, c.name, c."group", c.version, c.type, c.ecosystem, c.purl, c.licenses,
  vs."imageId", i.registry, i.repository, i.tag, i.digest, vs.workloads, vs.clusters,
  s."imageKey"`;

const COMPONENTS_FROM = Prisma.sql`
  FROM sbom_components c
  JOIN vs ON vs."imageSbomId" = c."imageSbomId"
  JOIN image_sboms s ON s.id = c."imageSbomId"
  JOIN images i ON i.id = vs."imageId"`;

@Injectable()
export class SbomRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  clusters(scope: AccessScope): Promise<SbomClusterRow[]> {
    return this.prisma.$queryRaw<SbomClusterRow[]>`
      SELECT c.id, c.name, c."displayName", c."sbomStatus"::text AS "sbomStatus", c."sbomError",
             c."sbomSyncedAt",
             (SELECT COUNT(*)::int FROM sbom_reports sr
              WHERE sr."clusterId" = c.id AND ${scopeCondition(scope, 'sr')}
                AND NOT sr.superseded AND NOT sr.excluded) AS reports
      FROM clusters c
      WHERE ${clusterScopeCondition(scope, 'c')}
      ORDER BY c.name`;
  }

  async overview(scope: AccessScope, filter: SbomFilter) {
    const vs = visibleSboms(scope, filter);
    const [images, components, licenses, byType, byLicense, top, byEcosystem, clusters] =
      await Promise.all([
        this.prisma.$queryRaw<{ images: number; workloads: number }[]>`
        WITH vs AS (${vs})
        SELECT COUNT(*)::int AS images, COALESCE(SUM(vs.workloads), 0)::int AS workloads FROM vs`,
        this.prisma.$queryRaw<{ components: number; unique: number; withoutLicense: number }[]>`
        WITH vs AS (${vs})
        SELECT COUNT(*)::int AS components,
               COUNT(DISTINCT (c.name, c.version))::int AS unique,
               COUNT(*) FILTER (WHERE COALESCE(cardinality(c.licenses), 0) = 0)::int AS "withoutLicense"
        FROM sbom_components c JOIN vs ON vs."imageSbomId" = c."imageSbomId"`,
        this.prisma.$queryRaw<{ licenses: number }[]>`
        WITH vs AS (${vs})
        SELECT COUNT(DISTINCT l)::int AS licenses
        FROM sbom_components c JOIN vs ON vs."imageSbomId" = c."imageSbomId",
             unnest(c.licenses) AS l`,
        this.prisma.$queryRaw<{ type: string; components: number }[]>`
        WITH vs AS (${vs})
        SELECT c.type, COUNT(*)::int AS components
        FROM sbom_components c JOIN vs ON vs."imageSbomId" = c."imageSbomId"
        GROUP BY c.type ORDER BY components DESC, c.type`,
        this.prisma.$queryRaw<{ license: string; components: number }[]>`
        WITH vs AS (${vs})
        SELECT l AS license, COUNT(*)::int AS components
        FROM sbom_components c JOIN vs ON vs."imageSbomId" = c."imageSbomId",
             unnest(c.licenses) AS l
        GROUP BY l ORDER BY components DESC, l LIMIT 10`,
        this.prisma.$queryRaw<
          {
            name: string;
            group: string | null;
            ecosystems: string[];
            images: number;
            versions: number;
          }[]
        >`
        WITH vs AS (${vs})
        SELECT c.name, c."group",
               array_remove(array_agg(DISTINCT c.ecosystem ORDER BY c.ecosystem), '') AS ecosystems,
               COUNT(DISTINCT c."imageSbomId")::int AS images,
               COUNT(DISTINCT c.version)::int AS versions
        FROM sbom_components c JOIN vs ON vs."imageSbomId" = c."imageSbomId"
        WHERE c.type NOT IN ('operating-system', 'application')
        GROUP BY c.name, c."group"
        ORDER BY images DESC, c.name LIMIT 10`,
        this.prisma.$queryRaw<{ ecosystem: string; components: number }[]>`
        WITH vs AS (${vs})
        SELECT c.ecosystem, COUNT(*)::int AS components
        FROM sbom_components c JOIN vs ON vs."imageSbomId" = c."imageSbomId"
        WHERE c.ecosystem <> ''
        GROUP BY c.ecosystem ORDER BY components DESC, c.ecosystem LIMIT 10`,
        this.prisma.$queryRaw<{ clusters: number }[]>`
        SELECT COUNT(DISTINCT sr."clusterId")::int AS clusters
        FROM sbom_reports sr WHERE ${visibleReports(scope, filter)}`,
      ]);
    return {
      images: images[0] ?? { images: 0, workloads: 0 },
      components: components[0] ?? { components: 0, unique: 0, withoutLicense: 0 },
      licenses: licenses[0]?.licenses ?? 0,
      clusters: clusters[0]?.clusters ?? 0,
      byEcosystem,
      byType,
      byLicense,
      top,
    };
  }

  async listComponents(
    scope: AccessScope,
    filter: SbomComponentFilter & { page: number; pageSize: number; sort: string },
  ): Promise<{ rows: SbomComponentRow[]; total: number }> {
    const vs = visibleSboms(scope, filter);
    const where = componentConditions(scope, filter);
    const order = orderBy(filter.sort, COMPONENT_SORT, Prisma.sql`c.name, c.version, c.id`);
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<SbomComponentRow[]>`
        WITH vs AS (${vs})
        SELECT p.*, (SELECT COUNT(DISTINCT f."vulnerabilityId")::int
                     ${this.vulnerabilityMatchOnPage(scope, filter)}) AS vulnerabilities
        FROM (
          SELECT ${COMPONENT_COLUMNS}
          ${COMPONENTS_FROM}
          WHERE ${where}
          ${order}
          LIMIT ${filter.pageSize} OFFSET ${(filter.page - 1) * filter.pageSize}
        ) p`,
      this.prisma.$queryRaw<{ total: number }[]>`
        WITH vs AS (${vs})
        SELECT COUNT(*)::int AS total
        FROM sbom_components c
        JOIN vs ON vs."imageSbomId" = c."imageSbomId"
        JOIN image_sboms s ON s.id = c."imageSbomId"
        WHERE ${where}`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }

  async countComponents(scope: AccessScope, filter: SbomComponentFilter): Promise<number> {
    const [row] = await this.prisma.$queryRaw<{ total: number }[]>`
      WITH vs AS (${visibleSboms(scope, filter)})
      SELECT COUNT(*)::int AS total
      FROM sbom_components c
      JOIN vs ON vs."imageSbomId" = c."imageSbomId"
      JOIN image_sboms s ON s.id = c."imageSbomId"
      WHERE ${componentConditions(scope, filter)}`;
    return row?.total ?? 0;
  }

  /** Streams components in id order, in batches (keyset pagination). */
  async *exportComponents(
    scope: AccessScope,
    filter: SbomComponentExportQuery,
    batchSize = 1_000,
  ): AsyncGenerator<SbomComponentRow[]> {
    const vs = visibleSboms(scope, filter);
    const where = componentConditions(scope, filter);
    let after = 0n;
    for (;;) {
      const rows = await this.prisma.$queryRaw<SbomComponentRow[]>`
        WITH vs AS (${vs})
        SELECT p.*, (SELECT COUNT(DISTINCT f."vulnerabilityId")::int
                     ${this.vulnerabilityMatchOnPage(scope, filter)}) AS vulnerabilities
        FROM (
          SELECT ${COMPONENT_COLUMNS}
          ${COMPONENTS_FROM}
          WHERE ${where} AND c.id > ${after}
          ORDER BY c.id
          LIMIT ${batchSize}
        ) p
        ORDER BY p.id::bigint`;
      if (rows.length === 0) return;
      yield rows;
      after = BigInt(rows[rows.length - 1]?.id ?? '0');
      if (rows.length < batchSize) return;
    }
  }

  async listImages(
    scope: AccessScope,
    query: SbomImageListQuery & { imageId?: string },
  ): Promise<{ rows: SbomImageRow[]; total: number }> {
    const vs = visibleSboms(scope, { ...query, imageQuery: query.q });
    const byImage = query.imageId
      ? Prisma.sql`WHERE vs."imageSbomId" IN ${sbomOfImage(query.imageId)}`
      : Prisma.empty;
    const order = orderBy(query.sort, IMAGE_SORT, Prisma.sql`i.repository, i.tag, s.id`);
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<SbomImageRow[]>`
        WITH vs AS (${vs})
        SELECT p.*, (SELECT COUNT(DISTINCT l)::int FROM sbom_components lc, unnest(lc.licenses) AS l
                     WHERE lc."imageSbomId" = p."imageSbomId") AS licenses
        FROM (
          SELECT vs."imageId" AS id, s.id AS "imageSbomId", i.registry, i.repository, i.tag, i.digest,
                 s."osFamily", s."osName", s."componentCount", s."dependencyCount", s."specVersion",
                 s."scannerName", s."scannerVersion", s."bomBytes", vs.workloads, vs.clusters,
                 vs."scannedAt"
          FROM vs
          JOIN image_sboms s ON s.id = vs."imageSbomId"
          JOIN images i ON i.id = vs."imageId"
          ${byImage}
          ${order}
          LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}
        ) p`,
      this.prisma.$queryRaw<{ total: number }[]>`
        WITH vs AS (${vs}) SELECT COUNT(*)::int AS total FROM vs ${byImage}`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }

  /** The workloads (current, visible reports) behind each image SBOM, for the PDF report. */
  workloads(
    scope: AccessScope,
    filter: Pick<SbomFilter, 'clusterId' | 'namespace'>,
  ): Promise<SbomWorkloadRow[]> {
    return this.prisma.$queryRaw<SbomWorkloadRow[]>`
      SELECT sr."imageSbomId", sr."resourceKind", sr."resourceName", sr."containerName"
      FROM sbom_reports sr
      WHERE ${visibleReports(scope, filter)} AND sr."imageSbomId" IS NOT NULL
      ORDER BY sr."resourceKind", sr."resourceName", sr."containerName"`;
  }

  /** The CycloneDX document (gzip) of an image SBOM, when a visible report uses it. */
  async bomOfImage(
    scope: AccessScope,
    imageId: string,
  ): Promise<{ bomGzip: Uint8Array; repository: string; tag: string } | null> {
    const [row] = await this.prisma.$queryRaw<
      { bomGzip: Uint8Array; repository: string; tag: string }[]
    >`
      WITH vs AS (${visibleSboms(scope, {})})
      SELECT s."bomGzip", i.repository, i.tag
      FROM vs
      JOIN image_sboms s ON s.id = vs."imageSbomId"
      JOIN images i ON i.id = vs."imageId"
      WHERE vs."imageSbomId" IN ${sbomOfImage(imageId)}`;
    return row ?? null;
  }

  /** The vulnerability count of a page row p (columns of COMPONENT_COLUMNS). */
  private vulnerabilityMatchOnPage(scope: AccessScope, filter: SbomFilter): Prisma.Sql {
    return Prisma.sql`
      FROM findings f
      JOIN vulnerability_reports vr ON vr.id = f."reportId"
      JOIN images vi ON vi.id = vr."imageId"
      WHERE ${and([visible(scope, 'f'), ...locationConditions('f', filter)])}
        AND f."packageName" IN (p.name, p."group" || ':' || p.name, p."group" || '/' || p.name)
        AND (f."installedVersion" = p.version
             OR regexp_replace(f."installedVersion", '^[0-9]+:', '') = p.version)
        AND ${imageKey('vi')} = p."imageKey"`;
  }
}
