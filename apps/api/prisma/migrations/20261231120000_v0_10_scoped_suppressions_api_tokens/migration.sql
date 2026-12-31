-- 0.10.0: suppressions limited to a cluster, namespace, image, or package (docs/adr/0025)
-- and read-only API tokens (docs/adr/0026).

-- Null means "any". Existing suppressions keep applying everywhere.
ALTER TABLE "vulnerability_suppressions"
    ADD COLUMN "clusterId" UUID,
    ADD COLUMN "namespace" TEXT,
    ADD COLUMN "image" TEXT,
    ADD COLUMN "packageName" TEXT,
    ADD CONSTRAINT "vulnerability_suppressions_namespace_format"
        CHECK ("namespace" IS NULL OR "namespace" ~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'),
    ADD CONSTRAINT "vulnerability_suppressions_image_length"
        CHECK ("image" IS NULL OR char_length("image") BETWEEN 1 AND 500),
    ADD CONSTRAINT "vulnerability_suppressions_package_length"
        CHECK ("packageName" IS NULL OR char_length("packageName") BETWEEN 1 AND 300);

-- One suppression per vulnerability (whatever the letter case) and scope.
DROP INDEX "vulnerability_suppressions_vulnerabilityId_key";
CREATE UNIQUE INDEX "vulnerability_suppressions_scope_key"
    ON "vulnerability_suppressions"
    (upper("vulnerabilityId"), "clusterId", "namespace", "image", "packageName") NULLS NOT DISTINCT;

ALTER TABLE "vulnerability_suppressions" ADD CONSTRAINT "vulnerability_suppressions_clusterId_fkey"
    FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- API tokens: only the SHA-256 of the token is stored.
CREATE TABLE "api_tokens" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "tokenHash" TEXT NOT NULL,
    "tokenHint" TEXT NOT NULL,
    "allClusters" BOOLEAN NOT NULL DEFAULT false,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "lastUsedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdById" UUID,
    "createdBy" TEXT,

    CONSTRAINT "api_tokens_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "api_tokens_name_length" CHECK (char_length("name") BETWEEN 1 AND 100),
    CONSTRAINT "api_tokens_description_length" CHECK ("description" IS NULL OR char_length("description") <= 500)
);

CREATE UNIQUE INDEX "api_tokens_tokenHash_key" ON "api_tokens"("tokenHash");

-- Names are unique whatever the letter case: they identify the token in the audit log.
CREATE UNIQUE INDEX "api_tokens_name_key" ON "api_tokens" (lower("name"));

CREATE TABLE "api_token_groups" (
    "tokenId" UUID NOT NULL,
    "groupId" UUID NOT NULL,

    CONSTRAINT "api_token_groups_pkey" PRIMARY KEY ("tokenId", "groupId")
);

CREATE INDEX "api_token_groups_groupId_idx" ON "api_token_groups"("groupId");

ALTER TABLE "api_token_groups" ADD CONSTRAINT "api_token_groups_tokenId_fkey"
    FOREIGN KEY ("tokenId") REFERENCES "api_tokens"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_token_groups" ADD CONSTRAINT "api_token_groups_groupId_fkey"
    FOREIGN KEY ("groupId") REFERENCES "groups"("id") ON DELETE CASCADE ON UPDATE CASCADE;
