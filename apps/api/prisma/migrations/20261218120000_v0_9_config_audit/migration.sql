-- 0.9.0: config audit reports of the Trivy Operator (docs/adr/0024). One row per
-- ConfigAuditReport or ClusterConfigAuditReport in config_audit_reports, one row per failed
-- check in config_audit_findings.

-- CreateEnum
CREATE TYPE "ConfigAuditStatus" AS ENUM ('AVAILABLE', 'UNAVAILABLE', 'FAILED');

-- AlterTable
ALTER TABLE "clusters" ADD COLUMN     "configAuditError" TEXT,
ADD COLUMN     "configAuditReportCount" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "configAuditStatus" "ConfigAuditStatus",
ADD COLUMN     "configAuditSyncedAt" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "sync_runs" ADD COLUMN     "configAuditError" TEXT,
ADD COLUMN     "configAuditReportsDeleted" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "configAuditReportsSeen" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "configAuditReportsWritten" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "configAuditStatus" "ConfigAuditStatus";

-- CreateTable
CREATE TABLE "config_audit_reports" (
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
    "workloadKey" TEXT NOT NULL,
    "scannerName" TEXT NOT NULL,
    "scannerVersion" TEXT NOT NULL,
    "criticalCount" INTEGER NOT NULL,
    "highCount" INTEGER NOT NULL,
    "mediumCount" INTEGER NOT NULL,
    "lowCount" INTEGER NOT NULL,
    "unknownCount" INTEGER NOT NULL,
    "failedCount" INTEGER NOT NULL,
    "passedCount" INTEGER NOT NULL,
    "superseded" BOOLEAN NOT NULL DEFAULT false,
    "excluded" BOOLEAN NOT NULL DEFAULT false,
    "reportUpdatedAt" TIMESTAMP(3) NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "lastSeenSyncRunId" UUID NOT NULL,

    CONSTRAINT "config_audit_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "config_audit_findings" (
    "id" BIGSERIAL NOT NULL,
    "reportId" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT NOT NULL,
    "checkId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "messages" TEXT NOT NULL,
    "remediation" TEXT NOT NULL,

    CONSTRAINT "config_audit_findings_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "config_audit_reports_clusterId_lastSeenSyncRunId_idx" ON "config_audit_reports"("clusterId", "lastSeenSyncRunId");

-- CreateIndex
CREATE UNIQUE INDEX "config_audit_reports_clusterId_namespace_name_key" ON "config_audit_reports"("clusterId", "namespace", "name");

-- CreateIndex
CREATE INDEX "config_audit_findings_clusterId_namespace_severity_idx" ON "config_audit_findings"("clusterId", "namespace", "severity");

-- CreateIndex
CREATE INDEX "config_audit_findings_reportId_idx" ON "config_audit_findings"("reportId");

-- CreateIndex
CREATE INDEX "config_audit_findings_checkId_idx" ON "config_audit_findings"("checkId");

-- AddForeignKey
ALTER TABLE "config_audit_reports" ADD CONSTRAINT "config_audit_reports_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "config_audit_findings" ADD CONSTRAINT "config_audit_findings_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "config_audit_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;
