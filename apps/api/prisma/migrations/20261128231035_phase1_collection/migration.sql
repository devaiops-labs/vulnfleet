-- CreateEnum
CREATE TYPE "Severity" AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "ReportScope" AS ENUM ('NAMESPACED', 'CLUSTER');

-- CreateEnum
CREATE TYPE "SyncStatus" AS ENUM ('RUNNING', 'SUCCESS', 'PARTIAL', 'FAILED');

-- CreateEnum
CREATE TYPE "ConnectionTestStatus" AS ENUM ('PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED');

-- CreateTable
CREATE TABLE "clusters" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "apiUrl" TEXT NOT NULL,
    "caCertPem" TEXT NOT NULL,
    "tokenCiphertext" BYTEA NOT NULL,
    "tokenIv" BYTEA NOT NULL,
    "tokenAuthTag" BYTEA NOT NULL,
    "tokenKeyVersion" TEXT NOT NULL,
    "tokenUpdatedAt" TIMESTAMP(3) NOT NULL,
    "syncIntervalSeconds" INTEGER NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "syncRequestedAt" TIMESTAMP(3),
    "lastSyncStartedAt" TIMESTAMP(3),
    "lastSyncFinishedAt" TIMESTAMP(3),
    "lastSuccessfulSyncAt" TIMESTAMP(3),
    "lastSyncStatus" "SyncStatus",
    "lastSyncError" TEXT,
    "lastSyncDurationMs" INTEGER,
    "reportCount" INTEGER NOT NULL DEFAULT 0,
    "findingCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "clusters_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "sync_runs" (
    "id" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),
    "durationMs" INTEGER,
    "status" "SyncStatus" NOT NULL DEFAULT 'RUNNING',
    "trigger" TEXT NOT NULL,
    "pages" INTEGER NOT NULL DEFAULT 0,
    "reportsSeen" INTEGER NOT NULL DEFAULT 0,
    "reportsWritten" INTEGER NOT NULL DEFAULT 0,
    "reportsUnchanged" INTEGER NOT NULL DEFAULT 0,
    "reportsSkipped" INTEGER NOT NULL DEFAULT 0,
    "reportsDeleted" INTEGER NOT NULL DEFAULT 0,
    "findingsWritten" INTEGER NOT NULL DEFAULT 0,
    "errorMessage" TEXT,

    CONSTRAINT "sync_runs_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "connection_tests" (
    "id" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "status" "ConnectionTestStatus" NOT NULL DEFAULT 'PENDING',
    "requestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),
    "durationMs" INTEGER,
    "message" TEXT,
    "details" JSONB,

    CONSTRAINT "connection_tests_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "images" (
    "id" UUID NOT NULL,
    "registry" TEXT NOT NULL,
    "repository" TEXT NOT NULL,
    "tag" TEXT NOT NULL,
    "digest" TEXT NOT NULL,

    CONSTRAINT "images_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "vulnerability_reports" (
    "id" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "scope" "ReportScope" NOT NULL,
    "namespace" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "uid" TEXT NOT NULL,
    "resourceVersion" TEXT NOT NULL,
    "contentHash" TEXT NOT NULL,
    "resourceKind" TEXT NOT NULL,
    "resourceName" TEXT NOT NULL,
    "resourceNamespace" TEXT NOT NULL,
    "containerName" TEXT NOT NULL,
    "imageId" UUID NOT NULL,
    "osFamily" TEXT,
    "osName" TEXT,
    "osEosl" BOOLEAN,
    "scannerName" TEXT NOT NULL,
    "scannerVersion" TEXT NOT NULL,
    "criticalCount" INTEGER NOT NULL,
    "highCount" INTEGER NOT NULL,
    "mediumCount" INTEGER NOT NULL,
    "lowCount" INTEGER NOT NULL,
    "unknownCount" INTEGER NOT NULL,
    "findingCount" INTEGER NOT NULL,
    "fixableCount" INTEGER NOT NULL,
    "reportUpdatedAt" TIMESTAMP(3) NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "lastSeenSyncRunId" UUID NOT NULL,

    CONSTRAINT "vulnerability_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "vulnerabilities" (
    "id" TEXT NOT NULL,
    "title" TEXT,
    "description" TEXT,
    "primaryLink" TEXT,
    "publishedAt" TIMESTAMP(3),
    "lastModifiedAt" TIMESTAMP(3),
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "vulnerabilities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "findings" (
    "id" BIGSERIAL NOT NULL,
    "reportId" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT NOT NULL,
    "vulnerabilityId" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "score" DOUBLE PRECISION,
    "packageName" TEXT NOT NULL,
    "installedVersion" TEXT NOT NULL,
    "fixedVersion" TEXT,
    "hasFix" BOOLEAN NOT NULL,
    "target" TEXT,
    "packageClass" TEXT,
    "packageType" TEXT,
    "packagePath" TEXT,

    CONSTRAINT "findings_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "daily_namespace_stats" (
    "date" DATE NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT NOT NULL,
    "reports" INTEGER NOT NULL,
    "occurrences" INTEGER NOT NULL,
    "criticalCount" INTEGER NOT NULL,
    "highCount" INTEGER NOT NULL,
    "mediumCount" INTEGER NOT NULL,
    "lowCount" INTEGER NOT NULL,
    "unknownCount" INTEGER NOT NULL,
    "fixableCount" INTEGER NOT NULL,
    "uniqueVulnerabilities" INTEGER NOT NULL,

    CONSTRAINT "daily_namespace_stats_pkey" PRIMARY KEY ("date","clusterId","namespace")
);

-- CreateTable
CREATE TABLE "daily_namespace_vulnerabilities" (
    "date" DATE NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT NOT NULL,
    "vulnerabilityId" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "fixable" BOOLEAN NOT NULL,

    CONSTRAINT "daily_namespace_vulnerabilities_pkey" PRIMARY KEY ("date","clusterId","namespace","vulnerabilityId")
);

-- CreateTable
CREATE TABLE "audit_events" (
    "id" BIGSERIAL NOT NULL,
    "occurredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "actorUserId" UUID,
    "actorLabel" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "targetType" TEXT,
    "targetId" TEXT,
    "details" JSONB,
    "ipAddress" TEXT,
    "userAgent" TEXT,

    CONSTRAINT "audit_events_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "clusters_name_key" ON "clusters"("name");

-- CreateIndex
CREATE INDEX "clusters_enabled_lastSyncStartedAt_idx" ON "clusters"("enabled", "lastSyncStartedAt");

-- CreateIndex
CREATE INDEX "sync_runs_clusterId_startedAt_idx" ON "sync_runs"("clusterId", "startedAt" DESC);

-- CreateIndex
CREATE INDEX "sync_runs_startedAt_idx" ON "sync_runs"("startedAt");

-- CreateIndex
CREATE INDEX "connection_tests_status_requestedAt_idx" ON "connection_tests"("status", "requestedAt");

-- CreateIndex
CREATE INDEX "connection_tests_clusterId_requestedAt_idx" ON "connection_tests"("clusterId", "requestedAt" DESC);

-- CreateIndex
CREATE INDEX "images_repository_idx" ON "images"("repository");

-- CreateIndex
CREATE UNIQUE INDEX "images_registry_repository_tag_digest_key" ON "images"("registry", "repository", "tag", "digest");

-- CreateIndex
CREATE INDEX "vulnerability_reports_clusterId_lastSeenSyncRunId_idx" ON "vulnerability_reports"("clusterId", "lastSeenSyncRunId");

-- CreateIndex
CREATE INDEX "vulnerability_reports_imageId_idx" ON "vulnerability_reports"("imageId");

-- CreateIndex
CREATE UNIQUE INDEX "vulnerability_reports_clusterId_namespace_name_key" ON "vulnerability_reports"("clusterId", "namespace", "name");

-- CreateIndex
CREATE INDEX "findings_clusterId_namespace_severity_idx" ON "findings"("clusterId", "namespace", "severity");

-- CreateIndex
CREATE INDEX "findings_vulnerabilityId_clusterId_namespace_idx" ON "findings"("vulnerabilityId", "clusterId", "namespace");

-- CreateIndex
CREATE INDEX "findings_reportId_idx" ON "findings"("reportId");

-- CreateIndex
CREATE INDEX "findings_packageName_idx" ON "findings"("packageName");

-- CreateIndex
CREATE INDEX "daily_namespace_stats_clusterId_date_idx" ON "daily_namespace_stats"("clusterId", "date");

-- CreateIndex
CREATE INDEX "daily_namespace_vulnerabilities_clusterId_date_idx" ON "daily_namespace_vulnerabilities"("clusterId", "date");

-- CreateIndex
CREATE INDEX "audit_events_occurredAt_idx" ON "audit_events"("occurredAt" DESC);

-- CreateIndex
CREATE INDEX "audit_events_targetType_targetId_idx" ON "audit_events"("targetType", "targetId");

-- AddForeignKey
ALTER TABLE "sync_runs" ADD CONSTRAINT "sync_runs_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "connection_tests" ADD CONSTRAINT "connection_tests_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "vulnerability_reports" ADD CONSTRAINT "vulnerability_reports_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "vulnerability_reports" ADD CONSTRAINT "vulnerability_reports_imageId_fkey" FOREIGN KEY ("imageId") REFERENCES "images"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "findings" ADD CONSTRAINT "findings_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "vulnerability_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "findings" ADD CONSTRAINT "findings_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "vulnerabilities"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "daily_namespace_stats" ADD CONSTRAINT "daily_namespace_stats_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "daily_namespace_vulnerabilities" ADD CONSTRAINT "daily_namespace_vulnerabilities_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Integrity rules that Prisma cannot express.
ALTER TABLE "vulnerability_reports"
  ADD CONSTRAINT "vulnerability_reports_scope_namespace_check"
  CHECK (("scope" = 'CLUSTER') = ("namespace" = ''));

ALTER TABLE "clusters"
  ADD CONSTRAINT "clusters_sync_interval_check" CHECK ("syncIntervalSeconds" BETWEEN 60 AND 86400),
  ADD CONSTRAINT "clusters_name_check" CHECK ("name" ~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$');
