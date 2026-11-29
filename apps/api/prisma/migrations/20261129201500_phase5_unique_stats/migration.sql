-- Phase 5 (load tests): precomputed unique-CVE counts per cluster and for the fleet.
-- CreateTable
CREATE TABLE "daily_cluster_stats" (
    "date" DATE NOT NULL,
    "clusterId" UUID NOT NULL,
    "uniqueVulnerabilities" INTEGER NOT NULL,

    CONSTRAINT "daily_cluster_stats_pkey" PRIMARY KEY ("date","clusterId"),
    CONSTRAINT "daily_cluster_stats_unique_non_negative" CHECK ("uniqueVulnerabilities" >= 0)
);

-- CreateTable
CREATE TABLE "daily_fleet_stats" (
    "date" DATE NOT NULL,
    "uniqueVulnerabilities" INTEGER NOT NULL,

    CONSTRAINT "daily_fleet_stats_pkey" PRIMARY KEY ("date"),
    CONSTRAINT "daily_fleet_stats_unique_non_negative" CHECK ("uniqueVulnerabilities" >= 0)
);

-- CreateIndex
CREATE INDEX "daily_cluster_stats_clusterId_date_idx" ON "daily_cluster_stats"("clusterId", "date");

-- AddForeignKey
ALTER TABLE "daily_cluster_stats" ADD CONSTRAINT "daily_cluster_stats_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Backfill from the existing daily sets.
INSERT INTO "daily_cluster_stats" ("date", "clusterId", "uniqueVulnerabilities")
SELECT d."date", d."clusterId", COUNT(*)::int
FROM (SELECT DISTINCT "date", "clusterId", "vulnerabilityId" FROM "daily_namespace_vulnerabilities") d
GROUP BY d."date", d."clusterId";

INSERT INTO "daily_fleet_stats" ("date", "uniqueVulnerabilities")
SELECT d."date", COUNT(*)::int
FROM (SELECT DISTINCT "date", "vulnerabilityId" FROM "daily_namespace_vulnerabilities") d
GROUP BY d."date";

