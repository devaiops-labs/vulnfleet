-- 0.8.0: exposed secret reports of the Trivy Operator (docs/adr/0023). One row per
-- ExposedSecretReport in secret_reports, one row per secret in secret_findings. The value of
-- a secret is never stored: "match" holds the reported line, masked by the collector.

-- CreateEnum
CREATE TYPE "SecretStatus" AS ENUM ('AVAILABLE', 'UNAVAILABLE', 'FAILED');

-- AlterTable
ALTER TABLE "clusters" ADD COLUMN     "secretError" TEXT,
ADD COLUMN     "secretReportCount" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "secretStatus" "SecretStatus",
ADD COLUMN     "secretSyncedAt" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "sync_runs" ADD COLUMN     "secretError" TEXT,
ADD COLUMN     "secretReportsDeleted" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "secretReportsSeen" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "secretReportsWritten" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "secretStatus" "SecretStatus";

-- CreateTable
CREATE TABLE "secret_reports" (
    "id" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "uid" TEXT NOT NULL,
    "resourceVersion" TEXT NOT NULL,
    "contentHash" TEXT NOT NULL,
    "resourceKind" TEXT NOT NULL,
    "resourceName" TEXT NOT NULL,
    "resourceNamespace" TEXT NOT NULL,
    "containerName" TEXT NOT NULL,
    "workloadKey" TEXT NOT NULL,
    "imageId" UUID NOT NULL,
    "scannerName" TEXT NOT NULL,
    "scannerVersion" TEXT NOT NULL,
    "criticalCount" INTEGER NOT NULL,
    "highCount" INTEGER NOT NULL,
    "mediumCount" INTEGER NOT NULL,
    "lowCount" INTEGER NOT NULL,
    "unknownCount" INTEGER NOT NULL,
    "secretCount" INTEGER NOT NULL,
    "superseded" BOOLEAN NOT NULL DEFAULT false,
    "excluded" BOOLEAN NOT NULL DEFAULT false,
    "reportUpdatedAt" TIMESTAMP(3) NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "lastSeenSyncRunId" UUID NOT NULL,

    CONSTRAINT "secret_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "secret_findings" (
    "id" BIGSERIAL NOT NULL,
    "reportId" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT NOT NULL,
    "ruleId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "target" TEXT NOT NULL,
    "match" TEXT NOT NULL,

    CONSTRAINT "secret_findings_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "secret_reports_clusterId_lastSeenSyncRunId_idx" ON "secret_reports"("clusterId", "lastSeenSyncRunId");

-- CreateIndex
CREATE INDEX "secret_reports_imageId_idx" ON "secret_reports"("imageId");

-- CreateIndex
CREATE UNIQUE INDEX "secret_reports_clusterId_namespace_name_key" ON "secret_reports"("clusterId", "namespace", "name");

-- CreateIndex
CREATE INDEX "secret_findings_clusterId_namespace_severity_idx" ON "secret_findings"("clusterId", "namespace", "severity");

-- CreateIndex
CREATE INDEX "secret_findings_reportId_idx" ON "secret_findings"("reportId");

-- CreateIndex
CREATE INDEX "secret_findings_ruleId_idx" ON "secret_findings"("ruleId");

-- AddForeignKey
ALTER TABLE "secret_reports" ADD CONSTRAINT "secret_reports_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "secret_reports" ADD CONSTRAINT "secret_reports_imageId_fkey" FOREIGN KEY ("imageId") REFERENCES "images"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "secret_findings" ADD CONSTRAINT "secret_findings_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "secret_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;
