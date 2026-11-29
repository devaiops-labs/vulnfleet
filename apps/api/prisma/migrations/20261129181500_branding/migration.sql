-- CreateTable
CREATE TABLE "branding" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "productName" TEXT,
    "tagline" TEXT,
    "accentColor" TEXT,
    "defaultTheme" TEXT,
    "loginMessage" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedById" UUID,

    CONSTRAINT "branding_pkey" PRIMARY KEY ("id"),
    -- A single row.
    CONSTRAINT "branding_singleton" CHECK ("id" = 1),
    CONSTRAINT "branding_accent_color" CHECK ("accentColor" IS NULL OR "accentColor" ~ '^#[0-9a-f]{6}$'),
    CONSTRAINT "branding_default_theme" CHECK ("defaultTheme" IS NULL OR "defaultTheme" IN ('system', 'light', 'dark'))
);

-- CreateTable
CREATE TABLE "branding_assets" (
    "kind" TEXT NOT NULL,
    "contentType" TEXT NOT NULL,
    "data" BYTEA NOT NULL,
    "sha256" TEXT NOT NULL,
    "byteSize" INTEGER NOT NULL,
    "width" INTEGER NOT NULL,
    "height" INTEGER NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedById" UUID,

    CONSTRAINT "branding_assets_pkey" PRIMARY KEY ("kind"),
    CONSTRAINT "branding_assets_kind" CHECK ("kind" IN ('logo-light', 'logo-dark', 'favicon')),
    CONSTRAINT "branding_assets_type" CHECK ("contentType" IN ('image/png', 'image/jpeg', 'image/webp', 'image/x-icon')),
    CONSTRAINT "branding_assets_size" CHECK ("byteSize" > 0 AND "byteSize" <= 524288)
);
