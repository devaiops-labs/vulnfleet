-- CreateEnum
CREATE TYPE "AuthProvider" AS ENUM ('LOCAL', 'OIDC');

-- CreateTable
CREATE TABLE "users" (
    "id" UUID NOT NULL,
    "provider" "AuthProvider" NOT NULL,
    "username" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "email" TEXT,
    "passwordHash" TEXT,
    "mustChangePassword" BOOLEAN NOT NULL DEFAULT false,
    "failedLoginCount" INTEGER NOT NULL DEFAULT 0,
    "lockedUntil" TIMESTAMP(3),
    "passwordChangedAt" TIMESTAMP(3),
    "issuer" TEXT,
    "subject" TEXT,
    "isPlatformAdmin" BOOLEAN NOT NULL DEFAULT false,
    "disabled" BOOLEAN NOT NULL DEFAULT false,
    "lastLoginAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "users_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "sessions" (
    "id" TEXT NOT NULL,
    "userId" UUID NOT NULL,
    "provider" "AuthProvider" NOT NULL,
    "oidcSid" TEXT,
    "idTokenCiphertext" BYTEA,
    "idTokenIv" BYTEA,
    "idTokenAuthTag" BYTEA,
    "idTokenKeyVersion" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "ipAddress" TEXT,
    "userAgent" TEXT,

    CONSTRAINT "sessions_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oidc_login_flows" (
    "id" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "codeVerifier" TEXT NOT NULL,
    "returnTo" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "oidc_login_flows_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "users_issuer_subject_key" ON "users"("issuer", "subject");

-- CreateIndex
CREATE INDEX "sessions_userId_idx" ON "sessions"("userId");

-- CreateIndex
CREATE INDEX "sessions_oidcSid_idx" ON "sessions"("oidcSid");

-- CreateIndex
CREATE INDEX "sessions_expiresAt_idx" ON "sessions"("expiresAt");

-- CreateIndex
CREATE INDEX "oidc_login_flows_expiresAt_idx" ON "oidc_login_flows"("expiresAt");

-- AddForeignKey
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_userId_fkey" FOREIGN KEY ("userId") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Hand-written constraints (Prisma cannot express them).

-- Local usernames are unique regardless of case.
CREATE UNIQUE INDEX "users_local_username_key" ON "users" (lower("username")) WHERE "provider" = 'LOCAL';

ALTER TABLE "users"
  ADD CONSTRAINT "users_provider_fields_check" CHECK (
    ("provider" = 'LOCAL' AND "passwordHash" IS NOT NULL AND "issuer" IS NULL AND "subject" IS NULL)
    OR ("provider" = 'OIDC' AND "passwordHash" IS NULL AND "issuer" IS NOT NULL AND "subject" IS NOT NULL)
  ),
  ADD CONSTRAINT "users_username_check" CHECK (char_length("username") BETWEEN 1 AND 255),
  ADD CONSTRAINT "users_failed_login_count_check" CHECK ("failedLoginCount" >= 0);

-- The encrypted id_token columns are all set or all empty.
ALTER TABLE "sessions"
  ADD CONSTRAINT "sessions_id_token_check" CHECK (
    ("idTokenCiphertext" IS NULL) = ("idTokenIv" IS NULL)
    AND ("idTokenCiphertext" IS NULL) = ("idTokenAuthTag" IS NULL)
    AND ("idTokenCiphertext" IS NULL) = ("idTokenKeyVersion" IS NULL)
  );
