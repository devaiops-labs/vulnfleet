-- AlterTable
ALTER TABLE "findings" ADD COLUMN "packagePurl" TEXT;

-- Reports stored before this column existed have no package URLs. Clearing the content
-- hash makes the next sync rewrite every report (and its findings) once.
UPDATE "vulnerability_reports" SET "contentHash" = '';
