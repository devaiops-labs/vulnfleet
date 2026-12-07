-- 0.5.0: namespaces excluded from the reports (docs/adr/0018) and outgoing email settings
-- (docs/adr/0019).

-- Reports in an excluded namespace: kept, but left out of every read, like superseded ones.
-- The collector sets it when it applies the policy (the fingerprint now covers exclusions).
ALTER TABLE "vulnerability_reports" ADD COLUMN "excluded" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "namespace_exclusions" (
    "id" UUID NOT NULL,
    "clusterId" UUID,
    "namespace" TEXT NOT NULL,
    "description" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdById" UUID,
    "createdBy" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedById" UUID,

    CONSTRAINT "namespace_exclusions_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "namespace_exclusions_namespace_format" CHECK ("namespace" ~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'),
    CONSTRAINT "namespace_exclusions_description_length" CHECK ("description" IS NULL OR char_length("description") <= 500)
);

-- One exclusion per namespace and cluster; a null cluster (every cluster) counts as a value.
CREATE UNIQUE INDEX "namespace_exclusions_clusterId_namespace_key"
    ON "namespace_exclusions" ("clusterId", "namespace") NULLS NOT DISTINCT;

ALTER TABLE "namespace_exclusions" ADD CONSTRAINT "namespace_exclusions_clusterId_fkey"
    FOREIGN KEY ("clusterId") REFERENCES "clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TYPE "SmtpSecurity" AS ENUM ('TLS', 'STARTTLS', 'NONE');

CREATE TABLE "email_settings" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "host" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    "security" "SmtpSecurity" NOT NULL,
    "username" TEXT,
    "passwordCiphertext" BYTEA,
    "passwordIv" BYTEA,
    "passwordAuthTag" BYTEA,
    "passwordKeyVersion" TEXT,
    "fromAddress" TEXT NOT NULL,
    "fromName" TEXT,
    "allowedDomains" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedById" UUID,

    CONSTRAINT "email_settings_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "email_settings_singleton" CHECK ("id" = 1),
    CONSTRAINT "email_settings_port_range" CHECK ("port" BETWEEN 1 AND 65535),
    -- The password is stored whole or not at all.
    CONSTRAINT "email_settings_password_complete" CHECK (
        ("passwordCiphertext" IS NULL) = ("passwordIv" IS NULL)
        AND ("passwordIv" IS NULL) = ("passwordAuthTag" IS NULL)
        AND ("passwordAuthTag" IS NULL) = ("passwordKeyVersion" IS NULL))
);
