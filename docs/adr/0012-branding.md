# 0012. Branding stored in the database, served publicly

- Status: accepted
- Date: 2026-11-29

## Context

Companies install Vulnfleet under their own name: product name, logo, colors, and a notice
on the sign-in page. The branding must show before anyone signs in, must not need a
rebuild or a redeploy, and must not open a way to run content in the portal's origin.

## Decision

- **Storage.** A singleton row (`branding`, `id = 1`, enforced by a CHECK) with nullable
  fields; null means the built-in default, so "customized" is exact. Images live in
  `branding_assets` (one row per kind: `logo-light`, `logo-dark`, `favicon`) as `bytea`,
  with their detected type, size, pixel size, and SHA-256. No file storage, no extra
  service, and every api replica sees the same data.
- **Serving.** `GET /api/v1/branding` is public and small (`Cache-Control: no-cache`).
  Image URLs carry the content hash (`?v=`), and `GET /api/v1/branding/assets/{kind}` answers
  with `ETag`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src
'none'; sandbox`, and `Cross-Origin-Resource-Policy: same-origin`.
- **Uploads** are platform-admin only, CSRF-protected, and audited. The body is the raw file
  (no multipart parser). The type is detected from the bytes, never from the declared
  `Content-Type` or a file name: PNG, JPEG, or WebP for logos; PNG or ICO for the favicon.
  SVG is refused (it is a document that can carry scripts and external references), as is
  anything not recognized. Limits: 512 KB and 2048×2048 pixels (read from the image header),
  so no browser is asked to decode a huge image.
- **Colors.** One accent color, `#rrggbb`, used for `--primary`, `--ring`, and the active
  menu indicator in both themes. It must reach 3:1 contrast (WCAG non-text) against the
  light and the dark background; the text color on it is computed (white or near-black,
  whichever contrasts more). The check is in `@vulnfleet/shared`, used by the form and by
  the api. Variables are set through the CSSOM, which the `style-src 'self'` CSP allows.
- **Text** (name, tagline, sign-in message) is plain text, rendered by React as text, with
  control characters refused (line breaks allowed only in the sign-in message).
- **Default theme** applies only to people who have not chosen a theme with the toggle.
- **Footer** (since 0.4.0). By default the footer says that Vulnfleet is not affiliated with
  Aqua Security, preceded by "Powered by Vulnfleet" on a rebranded portal. Platform admins
  can replace that text (one line of plain text, up to 200 characters) or hide the footer.
  The notice in the README is not affected.
- **Audit.** `branding.updated` (changed fields; the sign-in message only by length),
  `branding.asset_uploaded` (kind, type, bytes, pixel size, SHA-256), `branding.asset_removed`,
  `branding.reset`.

## Consequences

- Rebranding needs no redeploy; it shows on the next page load.
- The first paint uses the default title and favicon until `/api/v1/branding` answers
  (one small request, no flash of layout).
- Vector logos must be exported as PNG or WebP.
