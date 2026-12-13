-- 0.7.0: SBOM reports of the Trivy Operator (docs/adr/0021). Reports per cluster in
-- sbom_reports; components once per image (by digest) in image_sboms and sbom_components.

-- CreateEnum
CREATE TYPE "SbomStatus" AS ENUM ('AVAILABLE', 'UNAVAILABLE', 'FAILED');

-- AlterTable
ALTER TABLE "clusters" ADD COLUMN     "sbomError" TEXT,
ADD COLUMN     "sbomReportCount" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sbomStatus" "SbomStatus",
ADD COLUMN     "sbomSyncedAt" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "sync_runs" ADD COLUMN     "sbomError" TEXT,
ADD COLUMN     "sbomReportsDeleted" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sbomReportsSeen" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sbomReportsWritten" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sbomStatus" "SbomStatus";

-- CreateTable
CREATE TABLE "sbom_reports" (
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
    "workloadKey" TEXT NOT NULL,
    "imageId" UUID NOT NULL,
    "imageSbomId" UUID NOT NULL,
    "superseded" BOOLEAN NOT NULL DEFAULT false,
    "excluded" BOOLEAN NOT NULL DEFAULT false,
    "reportUpdatedAt" TIMESTAMP(3) NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "lastSeenSyncRunId" UUID NOT NULL,

    CONSTRAINT "sbom_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "image_sboms" (
    "id" UUID NOT NULL,
    "imageKey" TEXT NOT NULL,
    "imageId" UUID NOT NULL,
    "bomHash" TEXT NOT NULL,
    "specVersion" TEXT,
    "serialNumber" TEXT,
    "osFamily" TEXT,
    "osName" TEXT,
    "scannerName" TEXT NOT NULL,
    "scannerVersion" TEXT NOT NULL,
    "componentCount" INTEGER NOT NULL,
    "dependencyCount" INTEGER NOT NULL,
    "bomGzip" BYTEA NOT NULL,
    "bomBytes" INTEGER NOT NULL,
    "reportUpdatedAt" TIMESTAMP(3) NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "image_sboms_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "sbom_components" (
    "id" BIGSERIAL NOT NULL,
    "imageSbomId" UUID NOT NULL,
    "bomRef" TEXT,
    "type" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "group" TEXT,
    "version" TEXT NOT NULL,
    "purl" TEXT,
    "ecosystem" TEXT NOT NULL,
    "licenses" TEXT[],

    CONSTRAINT "sbom_components_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "sbom_reports_clusterId_lastSeenSyncRunId_idx" ON "sbom_reports"("clusterId", "lastSeenSyncRunId");

-- CreateIndex
CREATE INDEX "sbom_reports_imageSbomId_idx" ON "sbom_reports"("imageSbomId");

-- CreateIndex
CREATE INDEX "sbom_reports_imageId_idx" ON "sbom_reports"("imageId");

-- CreateIndex
CREATE UNIQUE INDEX "sbom_reports_clusterId_namespace_name_key" ON "sbom_reports"("clusterId", "namespace", "name");

-- CreateIndex
CREATE UNIQUE INDEX "image_sboms_imageKey_key" ON "image_sboms"("imageKey");

-- CreateIndex
CREATE INDEX "image_sboms_imageId_idx" ON "image_sboms"("imageId");

-- CreateIndex
CREATE INDEX "sbom_components_imageSbomId_idx" ON "sbom_components"("imageSbomId");

-- CreateIndex
CREATE INDEX "sbom_components_name_version_idx" ON "sbom_components"("name", "version");

-- AddForeignKey
ALTER TABLE "sbom_reports" ADD CONSTRAINT "sbom_reports_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sbom_reports" ADD CONSTRAINT "sbom_reports_imageId_fkey" FOREIGN KEY ("imageId") REFERENCES "images"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sbom_reports" ADD CONSTRAINT "sbom_reports_imageSbomId_fkey" FOREIGN KEY ("imageSbomId") REFERENCES "image_sboms"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "image_sboms" ADD CONSTRAINT "image_sboms_imageId_fkey" FOREIGN KEY ("imageId") REFERENCES "images"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sbom_components" ADD CONSTRAINT "sbom_components_imageSbomId_fkey" FOREIGN KEY ("imageSbomId") REFERENCES "image_sboms"("id") ON DELETE CASCADE ON UPDATE CASCADE;

