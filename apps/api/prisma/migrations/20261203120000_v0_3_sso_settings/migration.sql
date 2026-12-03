-- 0.3.0: single sign-on configured in the portal (System > Settings > Single sign on),
-- and no more automatic platform admins from single sign-on. See docs/adr/0017.

-- CreateTable
CREATE TABLE "sso_settings" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "providerType" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "issuerUrl" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "clientSecretCiphertext" BYTEA NOT NULL,
    "clientSecretIv" BYTEA NOT NULL,
    "clientSecretAuthTag" BYTEA NOT NULL,
    "clientSecretKeyVersion" TEXT NOT NULL,
    "scopes" TEXT NOT NULL DEFAULT 'openid profile email',
    "buttonLabel" TEXT NOT NULL,
    "autoRedirect" BOOLEAN NOT NULL DEFAULT false,
    "importedFromEnv" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedById" UUID,

    CONSTRAINT "sso_settings_pkey" PRIMARY KEY ("id"),
    -- A single provider for now.
    CONSTRAINT "sso_settings_singleton" CHECK ("id" = 1),
    CONSTRAINT "sso_settings_provider_type" CHECK ("providerType" IN ('keycloak-oidc')),
    -- Redirecting straight to a disabled provider would lock everyone out.
    CONSTRAINT "sso_settings_auto_redirect_needs_enabled" CHECK (NOT "autoRedirect" OR "enabled")
);

-- Up to 0.2.1, BOOTSTRAP_ADMIN_SUBS (and, in docker compose, its default) made single
-- sign-on users platform admins at every sign-in. From 0.3.0 only the first local admin
-- (created with the CLI) and users promoted explicitly in System > Users are admins.
-- Single sign-on admins without an audited promotion lose the role here, but only when
-- an enabled local platform admin remains, so the installation always keeps one.
WITH demoted AS (
    UPDATE "users" AS u
    SET "isPlatformAdmin" = false, "updatedAt" = CURRENT_TIMESTAMP
    WHERE u."provider" = 'OIDC'
      AND u."isPlatformAdmin"
      AND NOT EXISTS (
          SELECT 1 FROM "audit_events" AS a
          WHERE a."action" = 'user.updated'
            AND a."targetType" = 'user'
            AND a."targetId" = u."id"::text
            AND a."details" -> 'changes' -> 'isPlatformAdmin' ->> 'to' = 'true'
      )
      AND EXISTS (
          SELECT 1 FROM "users" AS l
          WHERE l."provider" = 'LOCAL' AND l."isPlatformAdmin" AND NOT l."disabled"
      )
    RETURNING u."id", u."username"
)
INSERT INTO "audit_events" ("actorLabel", "action", "targetType", "targetId", "details")
SELECT
    'system',
    'user.updated',
    'user',
    demoted."id"::text,
    jsonb_build_object(
        'username', demoted."username",
        'changes', jsonb_build_object(
            'isPlatformAdmin', jsonb_build_object('from', true, 'to', false)
        ),
        'reason', 'v0.3.0: platform admin is no longer granted by BOOTSTRAP_ADMIN_SUBS'
    )
FROM demoted;
