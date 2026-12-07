-- 0.4.0: the page footer is part of the branding (text, or hidden).
ALTER TABLE "branding" ADD COLUMN "footerText" TEXT;
ALTER TABLE "branding" ADD COLUMN "showFooter" BOOLEAN NOT NULL DEFAULT true;
