-- CreateTable
CREATE TABLE "groups" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "groups_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "group_members" (
    "groupId" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "addedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "addedById" UUID,

    CONSTRAINT "group_members_pkey" PRIMARY KEY ("groupId","userId")
);

-- CreateTable
CREATE TABLE "grants" (
    "id" UUID NOT NULL,
    "groupId" UUID NOT NULL,
    "clusterId" UUID NOT NULL,
    "namespace" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdById" UUID,

    CONSTRAINT "grants_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "group_members_userId_idx" ON "group_members"("userId");

-- CreateIndex
CREATE INDEX "grants_groupId_idx" ON "grants"("groupId");

-- CreateIndex
CREATE INDEX "grants_clusterId_idx" ON "grants"("clusterId");

-- AddForeignKey
ALTER TABLE "group_members" ADD CONSTRAINT "group_members_groupId_fkey" FOREIGN KEY ("groupId") REFERENCES "groups"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "group_members" ADD CONSTRAINT "group_members_userId_fkey" FOREIGN KEY ("userId") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "grants" ADD CONSTRAINT "grants_groupId_fkey" FOREIGN KEY ("groupId") REFERENCES "groups"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "grants" ADD CONSTRAINT "grants_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Hand-written constraints (Prisma cannot express them).

-- Group names are unique regardless of case.
CREATE UNIQUE INDEX "groups_name_key" ON "groups" (lower("name"));
ALTER TABLE "groups"
  ADD CONSTRAINT "groups_name_check" CHECK (char_length(trim("name")) BETWEEN 1 AND 100);

-- One grant per (group, cluster, namespace); NULL (whole cluster) counts as a value.
CREATE UNIQUE INDEX "grants_group_cluster_namespace_key"
  ON "grants" ("groupId", "clusterId", "namespace") NULLS NOT DISTINCT;

-- A namespace grant is a Kubernetes namespace name (DNS label). Never '': cluster-scoped
-- reports are stored with namespace '' and must only match whole-cluster grants.
ALTER TABLE "grants"
  ADD CONSTRAINT "grants_namespace_check"
  CHECK ("namespace" IS NULL OR "namespace" ~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$');
